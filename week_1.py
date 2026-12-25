import pandas as pd
from urllib.parse import urlparse

url = pd.read_csv("C:\\Advanced_Phishing_Detection_System\\data\\urls.csv")
webpage = pd.read_csv("C:\\Advanced_Phishing_Detection_System\\data\\webpage_text.csv")

print("URL dataset:", len(url))
print("Webpage text:", len(webpage))

url["domain"] = url["url"].apply(lambda x: urlparse(str(x)).netloc)

url["match_status"] = url["match_id"].isin(webpage["match_id"])

url["match_status"] = url["match_status"].map({True: "Matched",False: "Unmatched"})

manifest = pd.merge(url,webpage,on="match_id",how="left")

matched_records = (url["match_status"] == "Matched").sum()
unmatched_urls = (url["match_status"] == "Unmatched").sum()

unmatched_text = (~webpage["match_id"].isin(url["match_id"])).sum()

print("Matched Data:", matched_records)
print("Unmatched URL Data:", unmatched_urls)
print("Unmatched webpage text Data:", unmatched_text)

manifest.to_csv("manifest.csv", index=False)