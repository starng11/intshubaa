import os
from dotenv import load_dotenv

# Load environment variables from .env file (local development)
load_dotenv()

class Config:
    """Base configuration"""
    FLASK_ENV = os.getenv('FLASK_ENV', 'production')
    SECRET_KEY = os.getenv('SECRET_KEY', 'dev-secret-key-change-in-production')
    DEBUG = os.getenv('DEBUG', 'False').lower() == 'true'
    HOST = os.getenv('HOST', '0.0.0.0')
    PORT = int(os.getenv('PORT', 5000))
    
    # Intshuba specific
    INTSHUBA_DATA_DIR = os.getenv('INTSHUBA_DATA_DIR', os.path.expanduser('~/.intshuba'))
    APP_NAME = os.getenv('APP_NAME', 'Intshuba')
    APP_VERSION = os.getenv('APP_VERSION', '2.3.0')
    
    # API Keys
    STRIPE_KEY = os.getenv('STRIPE_KEY', '')
    GOOGLE_API_KEY = os.getenv('GOOGLE_API_KEY', '')
    GITHUB_TOKEN = os.getenv('GITHUB_TOKEN', '')
    
    # Database
    DATABASE_URL = os.getenv('DATABASE_URL', '')
    
    # Logging
    LOG_LEVEL = os.getenv('LOG_LEVEL', 'INFO')


class DevelopmentConfig(Config):
    """Development configuration"""
    DEBUG = True
    FLASK_ENV = 'development'


class ProductionConfig(Config):
    """Production configuration"""
    DEBUG = False
    FLASK_ENV = 'production'


class TestingConfig(Config):
    """Testing configuration"""
    TESTING = True
    DEBUG = True


# Select configuration based on environment
config_name = os.getenv('FLASK_ENV', 'production')
if config_name == 'development':
    config = DevelopmentConfig
elif config_name == 'testing':
    config = TestingConfig
else:
    config = ProductionConfig