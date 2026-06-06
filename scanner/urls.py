from django.urls import path
from . import views

urlpatterns = [
    path('', views.index, name='index'),
    path('run-scan/', views.run_scan, name='run_scan'),
]
