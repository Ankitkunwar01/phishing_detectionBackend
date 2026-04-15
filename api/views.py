from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
import json
import joblib
import os
import re
from urllib.parse import urlparse
import numpy as np
import pandas as pd
import socket
import whois
from datetime import datetime, timedelta
from django.utils import timezone
import traceback
import requests

from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated, IsAdminUser
from rest_framework.response import Response
from rest_framework.authtoken.models import Token
from django.contrib.auth import authenticate
from django.contrib.auth.models import User
from .models import UrlAnalysis, Comment

# Load the trained model and scaler
model_path = os.path.join(os.path.dirname(__file__), '..', 'phishing-ml', 'model', 'phishing_model.pkl')
scaler_path = os.path.join(os.path.dirname(__file__), '..', 'phishing-ml', 'model', 'scaler.pkl')

# Global variables to hold the model and scaler
model = None
scaler = None

def load_model():
    """Load the trained model and scaler"""
    global model, scaler
    try:
        model = joblib.load(model_path)
        scaler = joblib.load(scaler_path)
        print("Model and scaler loaded successfully")
    except Exception as e:
        print(f"Error loading model: {e}")
        model = None
        scaler = None

# Load model when the module is imported
load_model()

def get_domain_age_days(domain):
    """Get domain age in days"""
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date
        
        if creation_date:
            if isinstance(creation_date, list):
                creation_date = creation_date[0]
            
            age_days = (datetime.now() - creation_date).days
            return age_days
        else:
            return -1
    except:
        return -1

def extract_original_features(url):
    """Extract original features from URL for phishing detection (30 features)"""
    features = {}
    parsed_url = urlparse(url)
    domain = parsed_url.netloc.replace("www.", "")
    
    features["having_ip_address"] = 1 if re.search(r"\d+\.\d+\.\d+\.\d+", url) else 0
    features["url_length"] = len(url)
    shorteners = ["bit.ly", "tinyurl", "goo.gl", "t.co", "ow.ly", "buff.ly", "is.gd", "adf.ly"]
    features["shortining_service"] = 1 if any(shortener in url for shortener in shorteners) else 0
    features["having_at_symbol"] = 1 if "@" in url else 0
    features["double_slash_redirecting"] = 1 if url.count("//") > 1 else 0
    features["prefix_suffix"] = 1 if "-" in domain else 0
    
    domain_parts = domain.split(".")
    features["having_sub_domain"] = 1 if len(domain_parts) > 2 else 0
    features["sslfinal_state"] = 1 if parsed_url.scheme == "https" else 0
    
    domain_age = get_domain_age_days(domain)
    features["domain_registration_length"] = 1 if domain_age > 365 else 0 
    
    features["favicon"] = 1
    features["port"] = 1 if ":" in parsed_url.netloc and not parsed_url.netloc.startswith(("http", "https")) else 0
    features["request_url"] = 1
    features["url_of_anchor"] = 1
    features["links_in_tags"] = 1
    features["sfh"] = 1
    features["submitting_to_email"] = 1 if "mailto:" in url else 0
    features["abnormal_url"] = 1 if "@" in url or "//" in parsed_url.path else 0
    features["redirect"] = 1 if "//" in parsed_url.path else 0
    features["on_mouseover"] = 0
    features["rightclick"] = 1
    features["popupwindow"] = 0
    features["iframe"] = 0
    features["age_of_domain"] = 1 if domain_age > 180 else 0
    
    try:
        ip_address = socket.gethostbyname(domain)
        features["dnsrecord"] = 1
        features["ip_address"] = ip_address
    except:
        features["dnsrecord"] = 0
        features["ip_address"] = "Unknown"
    
    features["web_traffic"] = 1
    features["page_rank"] = 1
    features["google_index"] = 1
    features["links_pointing_to_page"] = 1
    features["statistical_report"] = 0
    features["https_token"] = 1 if "https" in domain.lower() or "http" in domain.lower() else 0
    features["domain_age_days"] = domain_age
    
    return features


@api_view(['POST'])
def register_user(request):
    username = request.data.get('username')
    password = request.data.get('password')
    if not username or not password:
        return Response({'error': 'Please provide username and password'}, status=400)
    if User.objects.filter(username=username).exists():
        return Response({'error': 'Username already exists'}, status=400)
    user = User.objects.create_user(username=username, password=password)
    token, _ = Token.objects.get_or_create(user=user)
    return Response({'token': token.key, 'is_admin': user.is_staff})

@api_view(['POST'])
def login_user(request):
    username = request.data.get('username')
    password = request.data.get('password')
    user = authenticate(username=username, password=password)
    if user is not None:
        token, _ = Token.objects.get_or_create(user=user)
        return Response({'token': token.key, 'is_admin': user.is_staff})
    return Response({'error': 'Invalid Credentials'}, status=400)

@api_view(['GET'])
@permission_classes([IsAuthenticated])
def get_user_urls(request):
    urls = request.user.scanned_urls.all()
    data = []
    for u in urls:
        data.append({
            'id': u.id,
            'url': u.url,
            'isPhishing': u.is_phishing,
            'riskScore': u.risk_score,
            'analyzedAt': u.analyzed_at.isoformat(),
            'features': u.features
        })
    return Response({'urls': data})


@csrf_exempt
def check_phishing(request):
    """Check if a URL is phishing or safe"""
    if request.method != 'POST':
        return JsonResponse({'error': 'Only POST method allowed'}, status=405)
    
    try:
        data = json.loads(request.body)
        url = data.get('url', '')
        
        # Check if URL exists on the internet (Strict Check Enforced)
        try:
            check_url = url if url.startswith('http') else f"http://{url}"
            headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            }
            # We enforce strict checking: only analyze URLs that actually exist and resolve.
            try:
                response = requests.head(check_url, headers=headers, timeout=5, allow_redirects=True)
                # Some sites return 400+ errors for bots. 403/401 means it exists but is protected.
                if response.status_code >= 400 and response.status_code not in [403, 401, 405]:
                    get_resp = requests.get(check_url, headers=headers, timeout=5, allow_redirects=True)
                    if get_resp.status_code >= 400 and get_resp.status_code not in [403, 401]:
                        return JsonResponse({'error': f'URL returned error {get_resp.status_code} (Unreachable)'}, status=400)
            except requests.exceptions.ConnectionError:
                return JsonResponse({'error': 'URL domain does not exist or refused connection'}, status=400)
            except requests.exceptions.Timeout:
                return JsonResponse({'error': 'URL connection timed out'}, status=400)
        except Exception as e:
             return JsonResponse({'error': f'URL validation failed: {str(e)}'}, status=400)
        
        # Check if URL analysis already exists
        twenty_four_hours_ago = timezone.now() - timedelta(hours=24)
        existing_analysis = UrlAnalysis.objects.filter(url=url, analyzed_at__gte=twenty_four_hours_ago).first()
        
        # Get authenticated user if provided
        user = None
        auth_header = request.headers.get('Authorization')
        if auth_header and auth_header.startswith('Token '):
            token_key = auth_header.split(' ')[1]
            try:
                token = Token.objects.get(key=token_key)
                user = token.user
            except Token.DoesNotExist:
                pass

        if existing_analysis:
            print(f"Returning cached result for URL: {url}")
            
            # Associate cached check with current user
            try:
                UrlAnalysis.objects.create(
                    user=user,
                    url=url,
                    is_phishing=existing_analysis.is_phishing,
                    risk_score=existing_analysis.risk_score,
                    features=existing_analysis.features
                )
            except Exception as e:
                print(f"Error saving cached DB: {e}")

            result = {
                'isPhishing': existing_analysis.is_phishing,
                'riskScore': round(existing_analysis.risk_score, 2),
                'reason': 'Cached result from previous analysis',
                'features': [f"{name}: {value}" for name, value in list(existing_analysis.features.items())[:10]],
                'additionalInfo': {
                    'ipAddress': existing_analysis.features.get('ip_address', 'Unknown'),
                    'domainAgeDays': existing_analysis.features.get('domain_age_days', -1)
                },
                'cached': True
            }
            return JsonResponse(result)
        
        features = extract_original_features(url)
        
        feature_names = [
            "having_ip_address", "url_length", "shortining_service", "having_at_symbol",
            "double_slash_redirecting", "prefix_suffix", "having_sub_domain", "sslfinal_state",
            "domain_registration_length", "favicon", "port", "request_url", "url_of_anchor",
            "links_in_tags", "sfh", "submitting_to_email", "abnormal_url", "redirect",
            "on_mouseover", "rightclick", "popupwindow", "iframe", "age_of_domain",
            "dnsrecord", "web_traffic", "page_rank", "google_index", "links_pointing_to_page",
            "statistical_report", "https_token"
        ]
        
        feature_dict = {name: [features.get(name, 0)] for name in feature_names}
        feature_df = pd.DataFrame(feature_dict)
        
        if scaler:
            feature_array = scaler.transform(feature_df)
        else:
            return JsonResponse({'error': 'Model not loaded properly'}, status=500)
        
        if model:
            probability = model.predict_proba(feature_array)[0]
            phishing_probability = float(probability[1]) 
            safe_probability = float(probability[0]) 
            
            if phishing_probability >= 0.7:
                is_phishing = True
                risk_score = phishing_probability * 100
                reason = "High confidence phishing detected"
            elif safe_probability >= 0.7:
                is_phishing = False
                risk_score = phishing_probability * 100
                reason = "High confidence safe website"
            elif phishing_probability >= 0.55:
                is_phishing = True
                risk_score = phishing_probability * 100
                reason = "Moderate confidence phishing detected"
            elif safe_probability >= 0.55:
                is_phishing = False
                risk_score = phishing_probability * 100
                reason = "Moderate confidence safe website"
            else:
                is_phishing = False
                risk_score = phishing_probability * 100
                reason = "Low confidence - Uncertain classification"
            
            # Save to Database natively
            try:
                UrlAnalysis.objects.create(
                    user=user,
                    url=url,
                    is_phishing=is_phishing,
                    risk_score=risk_score,
                    features={name: features.get(name, 0) for name in feature_names}
                )
            except Exception as e:
                print(f"Error saving to DB: {e}")
                traceback.print_exc()
            
            result = {
                'isPhishing': bool(is_phishing),
                'riskScore': round(risk_score, 2),
                'reason': reason,
                'features': [f"{name}: {value}" for name, value in zip(feature_names[:10], [features.get(name, 0) for name in feature_names[:10]])],
                'additionalInfo': {
                    'ipAddress': features.get('ip_address', 'Unknown'),
                    'domainAgeDays': features.get('domain_age_days', -1)
                },
                'cached': False
            }
            
            return JsonResponse(result)
        else:
            return JsonResponse({'error': 'Model not loaded properly'}, status=500)
            
    except json.JSONDecodeError:
        return JsonResponse({'error': 'Invalid JSON data'}, status=400)
    except Exception as e:
        return JsonResponse({'error': str(e)}, status=500)

@csrf_exempt
def analyze_url(request):
    """Analyze URL features in detail"""
    if request.method != 'POST':
        return JsonResponse({'error': 'Only POST method allowed'}, status=405)
    
    try:
        data = json.loads(request.body)
        url = data.get('url', '')
        
        if not url:
            return JsonResponse({'error': 'URL is required'}, status=400)
        
        features = extract_original_features(url)
        
        feature_names = [
            "having_ip_address", "url_length", "shortining_service", "having_at_symbol",
            "double_slash_redirecting", "prefix_suffix", "having_sub_domain", "sslfinal_state",
            "domain_registration_length", "favicon", "port", "request_url", "url_of_anchor",
            "links_in_tags", "sfh", "submitting_to_email", "abnormal_url", "redirect",
            "on_mouseover", "rightclick", "popupwindow", "iframe", "age_of_domain",
            "dnsrecord", "web_traffic", "page_rank", "google_index", "links_pointing_to_page",
            "statistical_report", "https_token"
        ]
        
        analysis = {
            'url': url,
            'features': {name: features.get(name, 0) for name in feature_names},
            'analysis': {
                'having_ip_address': 'Contains IP address, often used in phishing' if features.get('having_ip_address', 0) else 'No IP address detected',
                'url_length': f'URL length: {features.get("url_length", 0)} characters',
                'shortining_service': 'Uses URL shortening service' if features.get('shortining_service', 0) else 'Does not use URL shortening',
                'having_at_symbol': 'Contains @ symbol' if features.get('having_at_symbol', 0) else 'No @ symbol detected',
                'prefix_suffix': 'Uses prefix/suffix with dash' if features.get('prefix_suffix', 0) else 'No suspicious prefix/suffix',
                'having_sub_domain': 'Has multiple subdomains' if features.get('having_sub_domain', 0) else 'Normal subdomain structure',
                'domain_registration_length': 'Domain registered long ago' if features.get('domain_registration_length', 0) else 'Domain registered recently, may be suspicious',
                'port': 'Uses non-standard port' if features.get('port', 0) else 'Uses standard port',
                'submitting_to_email': 'Submits data to email, suspicious' if features.get('submitting_to_email', 0) else 'Does not submit to email',
                'age_of_domain': 'Domain has reasonable age' if features.get('age_of_domain', 0) else 'Domain is very new',
                'dnsrecord': 'DNS record found' if features.get('dnsrecord', 0) else 'No DNS record found',
                'ip_address': f"IP Address: {features.get('ip_address', 'Unknown')}",
                'domain_age': f"Domain age: {features.get('domain_age_days', -1)} days" if features.get('domain_age_days', -1) > 0 else 'Domain age: Unknown'
            }
        }
        
        return JsonResponse(analysis)
        
    except json.JSONDecodeError:
        return JsonResponse({'error': 'Invalid JSON data'}, status=400)
    except Exception as e:
        return JsonResponse({'error': str(e)}, status=500)

@api_view(['GET'])
@permission_classes([IsAdminUser])
def get_analyses(request):
    """Get all URL analyses - Admin only"""
    try:
        analyses = UrlAnalysis.objects.all().select_related('user')
        analyses_data = []
        for analysis in analyses:
            analyses_data.append({
                'id': analysis.id,
                'url': analysis.url,
                'isPhishing': analysis.is_phishing,
                'riskScore': analysis.risk_score,
                'analyzedAt': analysis.analyzed_at.isoformat(),
                'user': analysis.user.username if analysis.user else 'Anonymous'
            })
        
        return Response({'analyses': analyses_data})
    except Exception as e:
        return Response({'error': str(e)}, status=500)

@api_view(['POST'])
@permission_classes([IsAuthenticated])
def add_comment(request):
    """Add a comment to a URL"""
    try:
        url = request.data.get('url')
        text = request.data.get('text')
        
        if not url or not text:
            return Response({'error': 'URL and text are required'}, status=400)
            
        comment = Comment.objects.create(
            user=request.user,
            url=url,
            text=text
        )
        
        return Response({
            'message': 'Comment added successfully',
            'comment': {
                'id': comment.id,
                'url': comment.url,
                'text': comment.text,
                'user': comment.user.username,
                'createdAt': comment.created_at.isoformat()
            }
        })
    except Exception as e:
        return Response({'error': str(e)}, status=500)

@api_view(['GET'])
def get_recent_comments(request):
    """Get latest comments for the homepage feed"""
    try:
        comments = Comment.objects.select_related('user').order_by('-created_at')[:10]
        comments_data = [{
            'id': c.id,
            'url': c.url,
            'text': c.text,
            'user': c.user.username if c.user else 'Anonymous',
            'createdAt': c.created_at.isoformat()
        } for c in comments]
        return Response({'comments': comments_data})
    except Exception as e:
        return Response({'error': str(e)}, status=500)

@api_view(['GET'])
def get_recent_phishing_urls(request):
    """Get latest phishing URLs for the homepage feed"""
    try:
        analyses = UrlAnalysis.objects.filter(is_phishing=True).order_by('-analyzed_at')[:10]
        analyses_data = [{
            'id': a.id,
            'url': a.url,
            'riskScore': a.risk_score,
            'analyzedAt': a.analyzed_at.isoformat()
        } for a in analyses]
        return Response({'phishing_urls': analyses_data})
    except Exception as e:
        return Response({'error': str(e)}, status=500)

@api_view(['GET'])
@permission_classes([IsAdminUser])
def get_admin_stats(request):
    """Get aggregated stats for the Admin Dashboard"""
    try:
        total_scans = UrlAnalysis.objects.count()
        phishing_count = UrlAnalysis.objects.filter(is_phishing=True).count()
        safe_count = UrlAnalysis.objects.filter(is_phishing=False).count()
        total_users = User.objects.count()
        total_comments = Comment.objects.count()
        
        return Response({
            'totalScans': total_scans,
            'phishingDetected': phishing_count,
            'safeUrls': safe_count,
            'totalUsers': total_users,
            'totalComments': total_comments
        })
    except Exception as e:
        return Response({'error': str(e)}, status=500)