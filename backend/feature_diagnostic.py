
from app.url_analysis.features import extract_url_features


urls = [
    "https://faß.de/",
    "https://bücher.de/",
    "https://example.com:abc/",
    "https://example.com:99999/",
    "https://example.com:8080/",
    "https://[2001:db8::1]/",
]


for url in urls:
    try:
        features = extract_url_features(url)

        print(f"\nURL: {url}")
        print("Punycode:", features["has_punycode"])
        print("Port number:", features["port_number"])
        print(
            "Non-standard port:",
            features["has_non_standard_port"],
        )

    except Exception as error:
        print(f"\nURL: {url}")
        print("ERROR:", type(error).__name__, str(error))
