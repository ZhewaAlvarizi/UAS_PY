import requests

def check_headers(url):
    results = {"https": url.startswith("https://"), "headers": {}}
    security_headers = ["Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Strict-Transport-Security"]
    
    try:
        response = requests.get(url, timeout=5)
        for header in security_headers:
            results["headers"][header] = response.headers.get(header, "MISSING")
    except Exception as e:
        results["error"] = str(e)
    return results