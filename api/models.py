from django.db import models
from django.contrib.auth.models import User

class UrlAnalysis(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, null=True, blank=True, related_name='scanned_urls')
    url = models.URLField()
    is_phishing = models.BooleanField()
    risk_score = models.FloatField()
    features = models.JSONField()
    analyzed_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        db_table = 'url_analyses'
        verbose_name = 'URL Analysis'
        verbose_name_plural = 'URL Analyses'
        ordering = ['-analyzed_at']
    
    def __str__(self):
        return f"{self.url} - {'Phishing' if self.is_phishing else 'Safe'}"

class Comment(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, null=True, blank=True, related_name='comments')
    url = models.URLField()
    text = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'comments'
        verbose_name = 'Comment'
        verbose_name_plural = 'Comments'
        ordering = ['-created_at']

    def __str__(self):
        return f"Comment by {self.user.username if self.user else 'Anonymous'} on {self.url}"
