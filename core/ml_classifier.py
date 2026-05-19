from sklearn.ensemble import RandomForestClassifier
import joblib
import pandas as pd
import numpy as np
import os

class MLClassifier:
    def __init__(self, model_path='phish_model.pkl'):
        self.model_path = model_path
        self.model = None
        self.feature_names = [
            'length_url', 'length_hostname', 'length_path', 'length_query',
            'count_dot', 'count_hyphen', 'count_at', 'count_question',
            'count_ampersand', 'count_equal', 'count_underscore', 'count_tilde',
            'count_percent', 'count_slash', 'count_star', 'count_colon',
            'count_comma', 'count_semicolon', 'count_dollar', 'count_space',
            'has_www', 'has_com', 'is_ip_address', 'shannon_entropy',
            'has_brand_spoof', 'is_shortener', 'is_https', 'count_digits',
            'ratio_digits', 'count_letters'
        ]

    def load_or_train(self):
        if os.path.exists(self.model_path):
            self.model = joblib.load(self.model_path)
        else:
            self._train_synthetic()

    def _train_synthetic(self):
        print("[*] Training synthetic Random Forest model (first run)...")
        np.random.seed(42)
        
        # Generate normal data
        n_normal = 500
        normal_data = pd.DataFrame(np.random.rand(n_normal, len(self.feature_names)), columns=self.feature_names)
        normal_data['length_url'] = np.random.randint(20, 60, n_normal)
        normal_data['shannon_entropy'] = np.random.uniform(3.0, 4.5, n_normal)
        normal_data['has_brand_spoof'] = 0
        normal_data['is_shortener'] = 0
        normal_data['ratio_digits'] = np.random.uniform(0.0, 0.1, n_normal)
        normal_data['count_dot'] = np.random.randint(1, 3, n_normal)
        normal_data['label'] = 0
        
        # Generate phish data
        n_phish = 500
        phish_data = pd.DataFrame(np.random.rand(n_phish, len(self.feature_names)), columns=self.feature_names)
        phish_data['length_url'] = np.random.randint(50, 150, n_phish)
        phish_data['shannon_entropy'] = np.random.uniform(4.5, 6.0, n_phish)
        phish_data['has_brand_spoof'] = np.random.choice([0, 1], p=[0.2, 0.8], size=n_phish)
        phish_data['is_shortener'] = np.random.choice([0, 1], p=[0.7, 0.3], size=n_phish)
        phish_data['ratio_digits'] = np.random.uniform(0.1, 0.4, n_phish)
        phish_data['count_dot'] = np.random.randint(2, 6, n_phish)
        phish_data['label'] = 1
        
        df = pd.concat([normal_data, phish_data])
        X = df[self.feature_names]
        y = df['label']
        
        self.model = RandomForestClassifier(n_estimators=200, random_state=42)
        self.model.fit(X, y)
        joblib.dump(self.model, self.model_path)
        print("[+] Model trained and saved.")

    def predict(self, features_dict):
        if not self.model:
            self.load_or_train()
            
        df = pd.DataFrame([features_dict], columns=self.feature_names)
        for col in self.feature_names:
            if col not in df.columns:
                df[col] = 0
                
        df = df[self.feature_names]
        
        prob = self.model.predict_proba(df)[0]
        phish_prob = prob[1] * 100
        
        # Feature Importance Explanation
        importances = self.model.feature_importances_
        instance_vals = df.iloc[0].values
        
        # Simplified SHAP-like explanation
        contributions = instance_vals * importances
        top_contrib_indices = np.argsort(contributions)[::-1][:3]
        
        top_features = []
        for idx in top_contrib_indices:
            feat = self.feature_names[idx]
            val = instance_vals[idx]
            top_features.append({'feature': feat, 'value': val, 'importance_weight': importances[idx]})
            
        return {
            'phishing_probability': phish_prob,
            'is_phishing': phish_prob > 50.0,
            'top_indicators': top_features
        }
