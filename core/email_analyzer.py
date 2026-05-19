import email
from email import policy
import re
import os

class EmailAnalyzer:
    def __init__(self, email_source, is_gmail_id=False):
        self.email_source = email_source
        self.is_gmail_id = is_gmail_id
        self.headers = {}
        self.body = ""
        self.urls = []

    def load_email(self):
        if self.is_gmail_id:
            # Simulated Gmail API fetch
            self.headers = {
                'From': 'attacker@spoofed.com',
                'Subject': 'URGENT: Verify Your Account',
                'Message-ID': f'<{self.email_source}@mail.gmail.com>',
                'Authentication-Results': 'spf=fail dkim=fail'
            }
            self.body = "Please click here to verify your account immediately. Urgent action required. http://secure-login-verify-account.com/auth"
            self.urls = ['http://secure-login-verify-account.com/auth']
            return True
            
        if os.path.exists(self.email_source):
            with open(self.email_source, 'rb') as f:
                msg = email.message_from_binary_file(f, policy=policy.default)
                
            for key, value in msg.items():
                self.headers[key] = value
                
            if msg.is_multipart():
                for part in msg.walk():
                    content_type = part.get_content_type()
                    if content_type == "text/plain":
                        try:
                            self.body += part.get_payload(decode=True)
                        except:
                            pass
            else:
                try:
                    self.body = msg.get_payload(decode=True)
                except:
                    pass
                    
            # Extract URLs
            url_pattern = re.compile(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\(\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+')
            self.urls = url_pattern.findall(self.body)
            return True
        return False

    def analyze(self):
        results = {
            'headers_analysis': self.headers,
            'urgency_score': 0,
            'embedded_urls': self.urls,
            'authentication': {'SPF': 'Unknown', 'DKIM': 'Unknown'},
            'warnings': []
        }
        
        # Check authentication headers
        auth_results = str(self.headers.get('Authentication-Results', '')).lower()
        if 'spf=pass' in auth_results:
            results['authentication']['SPF'] = 'Pass'
        elif 'spf=' in auth_results:
            results['authentication']['SPF'] = 'Fail'
            results['warnings'].append("SPF Authentication Failed.")
            
        if 'dkim=pass' in auth_results:
            results['authentication']['DKIM'] = 'Pass'
        elif 'dkim=' in auth_results:
            results['authentication']['DKIM'] = 'Fail'
            results['warnings'].append("DKIM Authentication Failed.")

        # Social Engineering / Urgency
        urgency_keywords = ['urgent', 'immediate', 'suspend', 'verify', 'login', 'click here', 'password', 'update', 'alert', 'important']
        score = 0
        body_lower = self.body.lower()
        for kw in urgency_keywords:
            if kw in body_lower:
                score += 10
                results['warnings'].append(f"Urgency keyword found: '{kw}'")
        
        results['urgency_score'] = min(score, 100)
        
        # Cross-domain mismatch
        from_header = str(self.headers.get('From', ''))
        from_domain = ''
        if '@' in from_header:
            from_domain = from_header.split('@')[-1].strip('>').strip()
            
        for u in self.urls:
            if from_domain and from_domain not in u:
                results['warnings'].append(f"URL domain in body does not match Sender domain: {u}")
                
        return results
