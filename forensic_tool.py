import os
import hashlib
import csv
from datetime import datetime

print("========================================")
print(" DIGITAL FORENSIC INVESTIGATION TOOL ")
print("========================================")

# ==============================
# GET FOLDER PATH
# ==============================

folder_path = "F:\\Digital Forensic"
print("Scanning Folder:", folder_path)

if not os.path.exists(folder_path):
    print("Folder does not exist!")
    exit()

# ==============================
# CREATE REPORT FOLDER
# ==============================

if not os.path.exists("reports"):
    os.makedirs("reports")

# ==============================
# REPORT FILE
# ==============================

timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

report_name = f"reports/forensic_report_{timestamp}.csv"

# ==============================
# HASH FUNCTION
# ==============================

def generate_hash(file_path):

    md5 = hashlib.md5()
    sha256 = hashlib.sha256()

    try:
        with open(file_path, "rb") as f:

            data = f.read()

            md5.update(data)
            sha256.update(data)

        return md5.hexdigest(), sha256.hexdigest()

    except:
        return "Error", "Error"

# ==============================
# WRITE CSV REPORT
# ==============================

with open(report_name, "w", newline="", encoding="utf-8") as csvfile:

    writer = csv.writer(csvfile)

    writer.writerow([
        "File Name",
        "Path",
        "Size KB",
        "MD5",
        "SHA256",
        "Suspicious"
    ])

    suspicious_extensions = [".exe", ".bat", ".dll", ".tmp"]

    # ==============================
    # SCAN FILES
    # ==============================

    for root, dirs, files in os.walk(folder_path):

        for file in files:

            file_path = os.path.join(root, file)

            try:
                size = round(os.path.getsize(file_path) / 1024, 2)

                md5_hash, sha256_hash = generate_hash(file_path)

                extension = os.path.splitext(file)[1]

                suspicious = "Yes" if extension.lower() in suspicious_extensions else "No"

                writer.writerow([
                    file,
                    file_path,
                    size,
                    md5_hash,
                    sha256_hash,
                    suspicious
                ])

                print(f"Scanned: {file}")

            except Exception as e:
                print("Error:", e)

print("\nInvestigation Completed Successfully")
print("Report Saved:", report_name)