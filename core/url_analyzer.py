import re
import math
import requests
from urllib.parse import urlparse
from tld import get_tld

class URLAnalyzer:
    def __init__(self, url):
        if not url.startswith('http'):
            url = 'http://' + url
        self.url = url
        self.parsed = urlparse(self.url)
        self.hostname = self.parsed.hostname or ""
        self.path = self.parsed.path
        self.query = self.parsed.query
        
        self.BRANDS = ['paypal', 'google', 'apple', 'microsoft', 'facebook', 'amazon', 'netflix', 'bank', 'secure', 'login', 'update']
        self.SHORTENERS = ['bit.ly', 'tinyurl', 't.co', 'goo.gl', 'is.gd', 'cli.gs', 'yfrog.com', 'migre.me', 'ff.im', 'url4.eu']

    def calculate_entropy(self, text):
        if not text:
            return 0
        prob = [float(text.count(c)) / len(text) for c in dict.fromkeys(list(text))]
        entropy = - sum([p * math.log(p) / math.log(2.0) for p in prob])
        return entropy

    def extract_features(self):
        url = self.url
        host = self.hostname
        
        features = {}
        features['length_url'] = len(url)
        features['length_hostname'] = len(host)
        features['length_path'] = len(self.path)
        features['length_query'] = len(self.query)
        features['count_dot'] = url.count('.')
        features['count_hyphen'] = url.count('-')
        features['count_at'] = url.count('@')
        features['count_question'] = url.count('?')
        features['count_ampersand'] = url.count('&')
        features['count_equal'] = url.count('=')
        features['count_underscore'] = url.count('_')
        features['count_tilde'] = url.count('~')
        features['count_percent'] = url.count('%')
        features['count_slash'] = url.count('/')
        features['count_star'] = url.count('*')
        features['count_colon'] = url.count(':')
        features['count_comma'] = url.count(',')
        features['count_semicolon'] = url.count(';')
        features['count_dollar'] = url.count('$')
        features['count_space'] = url.count(' ')
        features['has_www'] = 1 if 'www.' in url else 0
        features['has_com'] = 1 if '.com' in url else 0
        
        # Check IP address
        ip_pattern = re.compile(r'(([01]?\d\d?|2[0-4]\d|25[0-5])\.([01]?\d\d?|2[0-4]\d|25[0-5])\.([01]?\d\d?|2[0-4]\d|25[0-5])\.([01]?\d\d?|2[0-4]\d|25[0-5]))')
        features['is_ip_address'] = 1 if ip_pattern.search(host) else 0
        
        features['shannon_entropy'] = self.calculate_entropy(url)
        features['has_brand_spoof'] = 1 if any(brand in url.lower() for brand in self.BRANDS) else 0
        features['is_shortener'] = 1 if any(short in host.lower() for short in self.SHORTENERS) else 0
        features['is_https'] = 1 if self.parsed.scheme == 'https' else 0
        
        digits = sum(c.isdigit() for c in url)
        features['count_digits'] = digits
        features['ratio_digits'] = digits / len(url) if len(url) > 0 else 0
        features['count_letters'] = sum(c.isalpha() for c in url)
        
        return features
        
    def analyze_redirects(self):
        redirect_chain = []
        try:
            response = requests.head(self.url, allow_redirects=True, timeout=5)
            for resp in response.history:
                redirect_chain.append(resp.url)
            redirect_chain.append(response.url)
        except Exception:
            pass
        return redirect_chain
