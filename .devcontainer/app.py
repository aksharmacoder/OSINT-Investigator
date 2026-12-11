import streamlit as st
import subprocess
import hashlib
import os
import requests
import whois
import dns.resolver
import phonenumbers
from phonenumbers import geocoder, carrier, timezone
from datetime import datetime
from PIL import Image
from PIL.ExifTags import TAGS

# Setup local cases directory (ignored by Git)
CASES_DIR = "cases"
os.makedirs(CASES_DIR, exist_ok=True)

# Page Configuration
st.set_page_config(
    page_title="OSINT-Investigator | Cyber Crime Toolkit",
    page_icon="🕵️",
    layout="wide"
)

def get_sha256(data_bytes):
    return hashlib.sha256(data_bytes).hexdigest()

def save_report(prefix, target, content):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_target = "".join(c for c in target if c.isalnum() or c in ("-", "_"))
    filename = f"{prefix}_{safe_target}_{timestamp}.txt"
    filepath = os.path.join(CASES_DIR, filename)
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(content)
    file_hash = get_sha256(content.encode("utf-8"))
    return filepath, file_hash

# Sidebar Navigation
st.sidebar.title("🕵️ OSINT-Investigator")
st.sidebar.markdown("Open-Source Cyber Crime & Reconnaissance Suite")
tool = st.sidebar.radio(
    "Select Investigation Module:",
    [
        "1. Username Hunter (Sherlock)",
        "2. Phone Number Intel",
        "3. IP & Geolocation Lookup",
        "4. Domain & DNS Recon",
        "5. Image EXIF & Evidence Hasher",
        "6. Google Dork Generator"
    ]
)

st.sidebar.divider()
st.sidebar.info("OPSEC Reminder: All saved reports go to `/cases` and are blocked from GitHub by `.gitignore`.")

# ==========================================
# MODULE 1: USERNAME HUNTER
# ==========================================
if tool == "1. Username Hunter (Sherlock)":
    st.header("🔍 Username Enumeration (Sherlock)")
    st.write("Search for a suspect's alias across 400+ public social media platforms.")
    
    username = st.text_input("Enter Target Username", placeholder="e.g., john_doe99")
    if st.button("Start Scan", type="primary"):
        if username.strip():
            with st.spinner(f"Scanning public platforms for '{username}'... This may take 30–60 seconds."):
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                out_path = os.path.join(CASES_DIR, f"sherlock_{username}_{timestamp}.txt")
                result = subprocess.run(
                    ["sherlock", username, "--output", out_path, "--print-found"],
                    capture_output=True, text=True
                )
                output_text = result.stdout if result.stdout else "No public profiles found or scan timed out."
                st.code(output_text, language="text")
                
                if os.path.exists(out_path):
                    with open(out_path, "rb") as f:
                        file_bytes = f.read()
                    st.success(f"Report saved to `{out_path}`")
                    st.caption(f"Evidence SHA-256 Hash: `{get_sha256(file_bytes)}`")
                    st.download_button("Download Report (.txt)", file_bytes, file_name=os.path.basename(out_path))
        else:
            st.warning("Please enter a username.")

# ==========================================
# MODULE 2: PHONE NUMBER INTEL
# ==========================================
elif tool == "2. Phone Number Intel":
    st.header("📞 Phone Number Reconnaissance")
    st.write("Identify country, telecom carrier, line validity, and timezone. Include the country code (e.g., `+91`).")
    
    phone_input = st.text_input("Enter Phone Number with Country Code", placeholder="+919876543210")
    if st.button("Analyze Number", type="primary"):
        if phone_input.strip():
            try:
                parsed = phonenumbers.parse(phone_input, None)
                is_valid = phonenumbers.is_valid_number(parsed)
                region = geocoder.description_for_number(parsed, "en")
                service_provider = carrier.name_for_number(parsed, "en")
                tz = timezone.time_zones_for_number(parsed)
                
                col1, col2, col3 = st.columns(3)
                col1.metric("Valid Number", "Yes" if is_valid else "No")
                col2.metric("Region / Country", region or "Unknown")
                col3.metric("Carrier / ISP", service_provider or "Unknown")
                
                report = (
                    f"Target: {phone_input}\n"
                    f"Valid: {is_valid}\n"
                    f"Region: {region}\n"
                    f"Carrier: {service_provider}\n"
                    f"Timezones: {', '.join(tz)}\n"
                )
                st.text_area("Summary Report", report, height=150)
                path, fhash = save_report("phone", phone_input, report)
                st.caption(f"Saved: `{path}` | SHA-256: `{fhash}`")
            except Exception as e:
                st.error(f"Invalid format: {e}")
        else:
            st.warning("Please enter a phone number.")

# ==========================================
# MODULE 3: IP & GEOLOCATION LOOKUP
# ==========================================
elif tool == "3. IP & Geolocation Lookup":
    st.header("🌐 Public IP & Geolocation Tracker")
    st.write("Trace a public IP address to its ISP, ASN, organization, and approximate city coordinates.")
    
    ip_addr = st.text_input("Enter Public IP Address", placeholder="e.g., 8.8.8.8")
    if st.button("Trace IP", type="primary"):
        if ip_addr.strip():
            try:
                res = requests.get(f"http://ip-api.com/json/{ip_addr.strip()}", timeout=10).json()
                if res.get("status") == "success":
                    col1, col2, col3 = st.columns(3)
                    col1.metric("Country", res.get("country", "N/A"))
                    col2.metric("City / Region", f"{res.get('city', 'N/A')}, {res.get('regionName', '')}")
                    col3.metric("ISP", res.get("isp", "N/A"))
                    
                    st.json(res)
                    
                    # Plot approximate location on map
                    if res.get("lat") and res.get("lon"):
                        st.map({"lat": [res["lat"]], "lon": [res["lon"]]})
                    
                    path, fhash = save_report("ip", ip_addr, str(res))
                    st.caption(f"Saved: `{path}` | SHA-256: `{fhash}`")
                else:
                    st.error(f"Lookup failed: {res.get('message', 'Unknown error')}")
            except Exception as e:
                st.error(f"Connection error: {e}")
        else:
            st.warning("Please enter an IP address.")

# ==========================================
# MODULE 4: DOMAIN & DNS RECON
# ==========================================
elif tool == "4. Domain & DNS Recon":
    st.header("🏢 Domain WHOIS & DNS Enumeration")
    st.write("Inspect public domain ownership, creation dates, registrars, and DNS mail/name servers.")
    
    domain = st.text_input("Enter Target Domain", placeholder="e.g., example.com")
    if st.button("Run Domain Recon", type="primary"):
        if domain.strip():
            report_lines = [f"=== DOMAIN RECON: {domain} ===\n"]
            
            with st.spinner("Fetching WHOIS and DNS records..."):
                # WHOIS
                st.subheader("WHOIS Registration Data")
                try:
                    w = whois.whois(domain.strip())
                    st.code(str(w), language="text")
                    report_lines.append(f"--- WHOIS ---\n{str(w)}\n")
                except Exception as e:
                    st.error(f"WHOIS failed: {e}")
                
                # DNS Records
                st.subheader("DNS Records")
                for record_type in ["A", "MX", "NS", "TXT"]:
                    try:
                        answers = dns.resolver.resolve(domain.strip(), record_type)
                        vals = [str(rdata) for rdata in answers]
                        st.write(f"**{record_type} Records:** {', '.join(vals)}")
                        report_lines.append(f"{record_type}: {', '.join(vals)}")
                    except Exception:
                        st.write(f"**{record_type} Records:** None found")
                
                full_report = "\n".join(report_lines)
                path, fhash = save_report("domain", domain, full_report)
                st.caption(f"Saved: `{path}` | SHA-256: `{fhash}`")
        else:
            st.warning("Please enter a domain name.")

# ==========================================
# MODULE 5: IMAGE EXIF & EVIDENCE HASHER
# ==========================================
elif tool == "5. Image EXIF & Evidence Hasher":
    st.header("📸 Image Metadata (EXIF) & Evidence Integrity")
    st.write("Upload an image to extract hidden camera/timestamp/GPS metadata and generate a court-ready SHA-256 hash.")
    
    uploaded_file = st.file_uploader("Upload Image Evidence", type=["jpg", "jpeg", "png", "tiff"])
    if uploaded_file is not None:
        file_bytes = uploaded_file.getvalue()
        st.image(uploaded_file, caption=uploaded_file.name, width=350)
        
        st.subheader("Digital Evidence Hash")
        st.code(f"SHA-256: {get_sha256(file_bytes)}", language="text")
        
        st.subheader("EXIF Metadata")
        try:
            img = Image.open(uploaded_file)
            exif_data = img._getexif()
            if exif_data:
                meta_dict = {}
                for tag_id, value in exif_data.items():
                    tag = TAGS.get(tag_id, tag_id)
                    meta_dict[str(tag)] = str(value)
                st.json(meta_dict)
            else:
                st.info("No EXIF metadata found (platforms like WhatsApp/Instagram usually strip this automatically).")
        except Exception as e:
            st.error(f"Could not read EXIF data: {e}")

# ==========================================
# MODULE 6: GOOGLE DORK GENERATOR
# ==========================================
elif tool == "6. Google Dork Generator":
    st.header("🎯 OSINT Google Dork Generator")
    st.write("Generate advanced search operators to find public mentions, leaked documents, and linked accounts.")
    
    target = st.text_input("Enter Target Name, Alias, Phone, or Email", placeholder="e.g., Rahul Sharma Delhi")
    if target.strip():
        q = target.strip()
        dorks = {
            "Exact Match Mentions": f'"{q}"',
            "Public PDF / Word Documents": f'"{q}" (filetype:pdf OR filetype:doc OR filetype:docx OR filetype:xls)',
            "Social Media Profiles": f'"{q}" (site:facebook.com OR site:instagram.com OR site:linkedin.com OR site:x.com)',
            "News & Court/Legal Mentions": f'"{q}" (site:indiankanoon.org OR "FIR" OR "arrested" OR "court")',
            "Pastebin / Text Leaks": f'"{q}" (site:pastebin.com OR site:github.com OR site:justpaste.it)'
        }
        
        for label, query in dorks.items():
            encoded = requests.utils.quote(query)
            url = f"https://www.google.com/search?q={encoded}"
            st.markdown(f"**{label}:** [`{query}`]({url})")
