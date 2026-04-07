import math
import re
import hashlib

class PasswordAnalyzer:
    def __init__(self, password):
        self.password = password
        self.pool_size = self._calculate_pool_size()
        
    def _calculate_pool_size(self):
        pool = 0
        if re.search(r'[a-z]', self.password): pool += 26
        if re.search(r'[A-Z]', self.password): pool += 26
        if re.search(r'[0-9]', self.password): pool += 107
        if re.search(r'[^a-zA-Z0-9]', self.password): pool += 32
        return pool

    def calculate_entropy(self):
        if self.pool_size == 0:
            return 0
        # Formula: H = L * log2(R)
        entropy = len(self.password) * math.log2(self.pool_size)
        return round(entropy, 2)

    def get_strength_label(self, entropy):
        if entropy < 40: return "Very Weak (Easily Crackable)"
        if entropy < 60: return "Weak (Subject to Brute Force)"
        if entropy < 80: return "Strong"
        return "Very Strong (Secure)"

    def crypto_recommendations(self):
        recs = []
        if len(self.password) < 12:
            recs.append("- Increase length to at least 12-16 characters.")
        if self.pool_size < 60:
            recs.append("- Mix uppercase, lowercase, numbers, and symbols.")
        
        # Recommendation for storage
        recs.append("- Implementation: Store this using Argon2id or BCrypt with a cost factor of 12+.")
        return recs

def main():
    pwd = input("Enter password to analyze: ")
    analyzer = PasswordAnalyzer(pwd)
    
    entropy_score = analyzer.calculate_entropy()
    strength = analyzer.get_strength_label(entropy_score)
    
    print(f"\n--- Security Report ---")
    print(f"Entropy: {entropy_score} bits")
    print(f"Strength: {strength}")
    print("\nCryptographic Recommendations:")
    for r in analyzer.crypto_recommendations():
        print(r)

if __name__ == "__main__":
    main()