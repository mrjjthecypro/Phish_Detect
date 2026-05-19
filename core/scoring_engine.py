from colorama import Fore, Style

class ScoringEngine:
    @staticmethod
    def calculate_score(url_results, domain_results, ml_results, email_results=None):
        score = 0
        
        # Base score from ML
        ml_prob = ml_results.get('phishing_probability', 0)
        score += (ml_prob * 0.5) # ML contributes 50%
        
        # Domain age penalty
        age = domain_results.get('whois_age_days', 999)
        if age < 180 and age != -1:
            score += 20
        elif age == -1:
            score += 15 # Unknown age
            
        # URL features penalty
        if url_results.get('has_brand_spoof'):
            score += 15
        if url_results.get('is_ip_address'):
            score += 15
            
        # Email penalties
        if email_results:
            urgency = email_results.get('urgency_score', 0)
            score += (urgency * 0.2) # Urgency contributes up to 20 points
            if email_results.get('authentication', {}).get('SPF') == 'Fail':
                score += 10
            if email_results.get('authentication', {}).get('DKIM') == 'Fail':
                score += 10
                
        score = min(score, 100)
        score = max(score, 0)
        
        severity = "SAFE"
        color = Fore.GREEN
        if score > 20:
            severity = "LOW"
            color = Fore.CYAN
        if score > 40:
            severity = "MEDIUM"
            color = Fore.YELLOW
        if score > 70:
            severity = "HIGH"
            color = Fore.LIGHTRED_EX
        if score > 90:
            severity = "CRITICAL"
            color = Fore.RED
            
        return {
            'final_score': round(score, 2),
            'severity': severity,
            'color': color,
            'mitigation': ScoringEngine._get_mitigation(severity)
        }

    @staticmethod
    def _get_mitigation(severity):
        if severity == "SAFE":
            return "No immediate action required. Normal operational vigilance."
        elif severity == "LOW":
            return "Monitor the URL/Domain. Standard spam filtering should handle similar threats."
        elif severity == "MEDIUM":
            return "Exercise caution. Do not enter credentials. Verify sender through secondary channels."
        elif severity == "HIGH":
            return "Do not interact! Block the domain/URL on perimeter firewalls and proxies. Initiate user awareness."
        else:
            return "IMMEDIATE ACTION: Block indicator across all security controls. Run endpoint scans on users who received this. Potential targeted attack."
