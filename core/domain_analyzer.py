import whois
import dns.resolver
from datetime import datetime

class DomainAnalyzer:
    def __init__(self, domain):
        self.domain = domain
        if ':' in self.domain:
            self.domain = self.domain.split(':')[0]

    def analyze(self):
        results = {
            'domain': self.domain,
            'whois_age_days': -1,
            'registrar': 'Unknown',
            'resolves_a': False,
            'resolves_mx': False,
            'risk_level': 'LOW',
            'warnings': []
        }
        
        if not self.domain:
            results['warnings'].append("No domain provided.")
            return results

        # WHOIS Analysis
        try:
            w = whois.whois(self.domain)
            if w.creation_date:
                creation_date = w.creation_date
                if isinstance(creation_date, list):
                    creation_date = creation_date[0]
                if isinstance(creation_date, datetime):
                    age = (datetime.now() - creation_date).days
                    results['whois_age_days'] = age
                    if age < 180:
                        results['warnings'].append(f"Domain is very young ({age} days old). High risk indicator.")
                        results['risk_level'] = 'HIGH'
            
            if w.registrar:
                results['registrar'] = w.registrar
                
        except Exception as e:
            results['warnings'].append(f"WHOIS lookup failed or domain not found.")
            results['risk_level'] = 'MEDIUM'
            
        # DNS Analysis
        try:
            answers = dns.resolver.resolve(self.domain, 'A')
            if len(answers) > 0:
                results['resolves_a'] = True
        except Exception:
            results['warnings'].append(f"Domain does not resolve to an IPv4 address (A record).")
            
        try:
            mx_answers = dns.resolver.resolve(self.domain, 'MX')
            if len(mx_answers) > 0:
                results['resolves_mx'] = True
        except Exception:
            results['warnings'].append(f"Domain has no MX records (cannot send/receive standard email directly).")

        return results
