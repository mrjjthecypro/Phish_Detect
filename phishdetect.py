#!/usr/bin/env python3
import argparse
import sys
import json
import csv
from colorama import init, Fore, Style

from core.url_analyzer import URLAnalyzer
from core.domain_analyzer import DomainAnalyzer
from core.email_analyzer import EmailAnalyzer
from core.ml_classifier import MLClassifier
from core.scoring_engine import ScoringEngine

init(autoreset=True)

def print_banner():
    banner = f"""
{Fore.CYAN}+============================================================+
| {Fore.LIGHTRED_EX}PhishDetect v1.0{Fore.CYAN} - Advanced Phishing Analysis Engine       |
| AI-Powered URL & Email Inspection for Red/Blue Teams       |
+============================================================+{Style.RESET_ALL}
    """
    print(banner)

def export_report(data, fmt, filename):
    if fmt == 'json':
        with open(filename, 'w') as f:
            clean_data = data.copy()
            if 'unified_scoring' in clean_data and 'color' in clean_data['unified_scoring']:
                del clean_data['unified_scoring']['color']
            json.dump(clean_data, f, indent=4)
        print(f"\n[+] Exported JSON report to {filename}")
    elif fmt == 'csv':
        with open(filename, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['Component', 'Key', 'Value'])
            for component, details in data.items():
                if isinstance(details, dict):
                    for k, v in details.items():
                        if k != 'color' and k != 'headers_analysis':
                            writer.writerow([component, k, str(v)])
        print(f"\n[+] Exported CSV report to {filename}")

def main():
    print_banner()
    parser = argparse.ArgumentParser(description="PhishDetect - Advanced Phishing URL & Email Analysis")
    parser.add_argument("--url", help="Target URL to analyze")
    parser.add_argument("--email", help="Path to .eml file to analyze")
    parser.add_argument("--gmail-id", help="Simulate fetching via Gmail Message-ID")
    parser.add_argument("--train", action="store_true", help="Force retrain the ML model")
    parser.add_argument("--export", choices=['json', 'csv'], help="Export results to specified format")
    parser.add_argument("--out", help="Output filename for export (default: report.json/csv)", default="report")

    args = parser.parse_args()

    if not args.url and not args.email and not args.gmail_id and not args.train:
        parser.print_help()
        sys.exit(1)

    ml = MLClassifier('phish_model.pkl')
    if args.train:
        ml._train_synthetic()
        if not args.url and not args.email and not args.gmail_id:
            sys.exit(0)

    ml.load_or_train()

    report_data = {}
    url_results = {}
    domain_results = {}
    ml_results = {}
    email_results = None

    url_to_test = args.url

    # Email Phase
    if args.email or args.gmail_id:
        print(f"{Fore.YELLOW}[*] PHASE 4: Email Analysis...{Style.RESET_ALL}")
        em_analyzer = EmailAnalyzer(args.gmail_id if args.gmail_id else args.email, is_gmail_id=bool(args.gmail_id))
        if em_analyzer.load_email():
            email_results = em_analyzer.analyze()
            print(f"    - Embedded URLs found: {len(email_results['embedded_urls'])}")
            for w in email_results['warnings']:
                print(f"    {Fore.LIGHTRED_EX}! {w}{Style.RESET_ALL}")
            
            # Add to report safely removing large raw data
            safe_email_results = email_results.copy()
            if 'headers_analysis' in safe_email_results:
                del safe_email_results['headers_analysis']
            report_data['email_analysis'] = safe_email_results
            
            if not url_to_test and email_results['embedded_urls']:
                url_to_test = email_results['embedded_urls'][0]
                print(f"    - Auto-selected URL for deep analysis: {url_to_test}")
        else:
            print(f"{Fore.RED}[-] Failed to load email source.{Style.RESET_ALL}")

    if url_to_test:
        print(f"\n{Fore.YELLOW}[*] PHASE 1: URL Analysis...{Style.RESET_ALL}")
        url_analyzer = URLAnalyzer(url_to_test)
        url_results = url_analyzer.extract_features()
        redirects = url_analyzer.analyze_redirects()
        
        print(f"    - Target: {url_to_test}")
        print(f"    - Entropy: {url_results['shannon_entropy']:.2f}")
        print(f"    - Brand Spoofing detected: {'Yes' if url_results['has_brand_spoof'] else 'No'}")
        if redirects:
            print(f"    - Redirect Chain: {' -> '.join(redirects)}")
        
        report_data['url_analysis'] = url_results

        print(f"\n{Fore.YELLOW}[*] PHASE 2: Domain Reputation...{Style.RESET_ALL}")
        domain_analyzer = DomainAnalyzer(url_analyzer.hostname)
        domain_results = domain_analyzer.analyze()
        
        print(f"    - Domain: {domain_results['domain']}")
        age = domain_results['whois_age_days']
        print(f"    - Age: {age} days" if age != -1 else "    - Age: Unknown")
        print(f"    - Registrar: {domain_results['registrar']}")
        for w in domain_results['warnings']:
            print(f"    {Fore.LIGHTRED_EX}! {w}{Style.RESET_ALL}")
            
        report_data['domain_reputation'] = domain_results

        print(f"\n{Fore.YELLOW}[*] PHASE 3: ML Classification...{Style.RESET_ALL}")
        ml_results = ml.predict(url_results)
        print(f"    - Phishing Probability: {ml_results['phishing_probability']:.2f}%")
        print(f"    - ML Classification: {'PHISHING' if ml_results['is_phishing'] else 'LEGITIMATE'}")
        print("    - Top Features driving decision:")
        for feat in ml_results['top_indicators']:
            print(f"      > {feat['feature']} (value: {feat['value']:.2f})")
            
        report_data['ml_classification'] = ml_results

    # Unified Scoring
    if url_to_test or email_results:
        print(f"\n{Fore.YELLOW}[*] PHASE 5: Unified Scoring...{Style.RESET_ALL}")
        score_data = ScoringEngine.calculate_score(url_results, domain_results, ml_results if url_to_test else {}, email_results)
        
        color = score_data['color']
        print(f"    - Aggregate Risk Score: {color}{score_data['final_score']} / 100{Style.RESET_ALL}")
        print(f"    - Severity Level: {color}{Style.BRIGHT}{score_data['severity']}{Style.RESET_ALL}")
        print(f"    - Mitigation: {score_data['mitigation']}")
        
        report_data['unified_scoring'] = score_data

    if args.export:
        ext = args.export
        filename = f"{args.out}.{ext}" if not args.out.endswith(f".{ext}") else args.out
        export_report(report_data, ext, filename)

if __name__ == "__main__":
    main()
