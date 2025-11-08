import re

class CertificateExtractor:
    PATTERNS = {
        "PEM Сертификаты": r"-----BEGIN\s+(?:CERTIFICATE|PUBLIC\s+KEY)-----[\s\S]*?-----END\s+(?:CERTIFICATE|PUBLIC\s+KEY)-----",
        "PGP/GPG ключи": r"-----BEGIN\s+PGP\s+(?:MESSAGE|PUBLIC\s+KEY\s+BLOCK|SIGNATURE)-----[\s\S]*?-----END\s+PGP\s+(?:MESSAGE|PUBLIC\s+KEY\s+BLOCK|SIGNATURE)-----",
        "X.509 Certificate": r"-----BEGIN\s+CERTIFICATE-----[\s\S]+?-----END\s+CERTIFICATE-----",
        "SSH ключи": r"-----BEGIN\s+(?:OPENSSH\s+PRIVATE\s+KEY|RSA\s+PRIVATE\s+KEY|DSA\s+PRIVATE\s+KEY)-----[\s\S]+?-----END\s+(?:OPENSSH\s+PRIVATE\s+KEY|RSA\s+PRIVATE\s+KEY|DSA\s+PRIVATE\s+KEY)-----",
        "PGP ключи": r"-----BEGIN\s+PGP\s+(?:PUBLIC\s+KEY\s+BLOCK|PRIVATE\s+KEY\s+BLOCK)-----[\s\S]+?-----END\s+PGP\s+(?:PUBLIC\s+KEY\s+BLOCK|PRIVATE\s+KEY\s+BLOCK)-----"
    }
    
    @classmethod
    def extract(cls, content):
        results = []
        for name, pattern in cls.PATTERNS.items():
            matches = re.finditer(pattern, content, re.IGNORECASE | re.DOTALL)
            for match in matches:
                results.append({
                    'type': name,
                    'value': match.group(0),
                    'category': 'Сертификаты'
                })
        return results
