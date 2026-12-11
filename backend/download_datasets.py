"""Download the public corpora used to train SentinelGuard's email model (they are not stored in git).

Run from the project root:   venv\\Scripts\\python backend\\download_datasets.py
Then train:                  venv\\Scripts\\python backend\\email_model\\train_email_model.py

Sources and licences
* Nazario phishing corpus (real phishing emails, 2015-2025) - https://monkey.org/~jose/phishing/
  Licence: CC BY 4.0 - attribution: Jose Nazario, "Phishing Corpus".
* SpamAssassin public corpus (legitimate "ham" mail) - https://spamassassin.apache.org/old/publiccorpus/
* "Phishing Email Detection" dataset (Kaggle, mirrored on Hugging Face by zefang-liu)
  https://huggingface.co/datasets/zefang-liu/phishing-email-dataset - see the dataset page for licence.
Already in the repository folder backend/dataset (not downloaded here):
* emails.csv  - Enron spam/ham (V. Kaminski mailbox), as used by the original project
* urldata.csv - labelled URLs (good/bad) for the URL model
* dataset.arff - UCI "Phishing Websites" for the browser extension's Random Forest
"""
import os
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "backend", "dataset")

FILES = [(f"https://monkey.org/~jose/phishing/phishing-{year}", os.path.join("nazario", f"phishing-{year}"))
         for year in range(2015, 2026)]
FILES += [(f"https://spamassassin.apache.org/old/publiccorpus/{name}", os.path.join("spamassassin", name))
          for name in ("20030228_easy_ham.tar.bz2", "20030228_easy_ham_2.tar.bz2", "20030228_hard_ham.tar.bz2")]
FILES += [("https://huggingface.co/datasets/zefang-liu/phishing-email-dataset/resolve/main/Phishing_Email.csv",
           os.path.join("phishing_email", "Phishing_Email.csv"))]


def main():
    for url, rel in FILES:
        target = os.path.join(DATA, rel)
        if os.path.exists(target) and os.path.getsize(target) > 0:
            print(f"already present: {rel}")
            continue
        os.makedirs(os.path.dirname(target), exist_ok=True)
        print(f"downloading {url}")
        request = urllib.request.Request(url, headers={"User-Agent": "SentinelGuard-dataset-downloader"})
        try:
            with urllib.request.urlopen(request, timeout=120) as response, open(target + ".part", "wb") as out:
                while True:
                    chunk = response.read(1 << 20)
                    if not chunk:
                        break
                    out.write(chunk)
            os.replace(target + ".part", target)
        except OSError as e:
            print(f"  FAILED: {e}", file=sys.stderr)
    print("done")


if __name__ == "__main__":
    main()
