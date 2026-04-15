from django.urls import path
from . import views

urlpatterns = [
    path('check-phishing/', views.check_phishing, name='check_phishing'),
    path('analyze-url/', views.analyze_url, name='analyze_url'),
    path('analyses/', views.get_analyses, name='get_analyses'),
    path('register/', views.register_user, name='register_user'),
    path('login/', views.login_user, name='login_user'),
    path('user-urls/', views.get_user_urls, name='get_user_urls'),
    path('add-comment/', views.add_comment, name='add_comment'),
    path('recent-comments/', views.get_recent_comments, name='get_recent_comments'),
    path('recent-phishing/', views.get_recent_phishing_urls, name='get_recent_phishing_urls'),
    path('admin-stats/', views.get_admin_stats, name='get_admin_stats'),
]