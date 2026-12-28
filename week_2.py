import pandas as pd
from urllib.parse import urlsplit
import hashlib

df = pd.read_csv("C:\\Advanced_Phishing_Detection_System\\manifest.csv")

def get_domain(url):
    try:
        url = str(url).strip()
        
        if not url:
            return""
        if "://" not in url:
            url = "http://" + url
        domain = urlsplit(url).hostname
        
        if not domain:
            return""
        domain = domain.lower().rstrip(".")
        
        if domain.startswith("www."):
            domain = domain[4:]
        
        return domain
    
    except:
        return""
    
df["normalized_domain"] = df["url"].apply(get_domain)
df["parse_ok"] = df["normalized_domain"] != ""

def get_campaign(url):
    try:
        url = str(url)

        if "://" not in url:
            url = "http://" + url
        path = urlsplit(url).path.strip("/").split("/")[0]
        return get_domain(url) + "/" + (path or "root")
    except:
        return ""
df["campaign"] = df["url"].apply(get_campaign)

df["duplicate_domain"] = df["normalized_domain"].duplicated(keep=False)
df["duplicate_campaign"] = df["campaign"].duplicated(keep=False)

def get_partition(domain):
    value = int(
        hashlib.md5(domain.encode()).hexdigest(),
        16
    ) % 100
    if value < 70:
        return "train"
    elif value < 85:
        return "validation"
    return "test"

df["partition"] = df["normalized_domain"].apply(lambda x: get_partition(x) if x else "unparsed")
df = df.drop_duplicates(subset=["url"])

df.to_csv("manifest_week2.csv",index=False)

test_urls = ["https://example.com","example.com","http://","https://","://bad-url","http://[invalid"]
tests = pd.DataFrame({"url": test_urls})

tests["parsed_domain"] = tests["url"].apply(get_domain)
tests["parse_ok"] = tests["parsed_domain"] != ""
tests.to_csv("parse_tests.csv",index=False)

print("Total records:", len(df))
print("Parsed records:", df["parse_ok"].sum())
print("Duplicate domains:", df["duplicate_domain"].sum())
print("Duplicate campaigns:", df["duplicate_campaign"].sum())