# 🔐 AI Phishing Detection System

## Project Overview
This project is a **comprehensive phishing detection system** designed to analyze URLs and QR codes for potential threats. It combines **rule-based analysis, AI-driven reasoning, and optional deep scan capabilities** to provide users with an accurate assessment of web security. The system also maintains a **database of scanned links**, helping track safe and suspicious URLs over time.  

---

## Features

### 🌐 URL Phishing Detector
- **Rule-Based Analysis**: Checks URL structure for common phishing indicators such as:
  - Unusual length, excessive dots or slashes
  - Presence of numbers, special characters (`@`, `-`, `,`)
  - Suspicious keywords (`login`, `verify`, `bank`, etc.)
  - IP addresses instead of domains
- **AI Analysis**: Uses AI (Gemini API) to detect:
  - Humanized phishing attempts (e.g., `rn` instead of `m`)
  - Brand impersonation
  - Unusual or unknown domain names
  - Hidden phishing strategies
- **Deep Scan (Optional)**: Fetches page content (excluding scripts/styles) and detects:
  - Credential harvesting
  - Hidden AI prompts
  - Suspicious redirects
  - Brand impersonation patterns

---

### 📷 QR Code Phishing Detector
- Detects and decodes QR codes from:
  - Uploaded images  
  - Camera capture
- Performs **rule-based and AI analysis** on extracted URLs.
- Supports **deep scan** for thorough inspection.

---

### 🗂 Database Integration
- Stores **all scanned URLs** and their analysis results (Safe / Suspicious / Highly Suspicious).  
- Includes a **short AI analysis summary**.  
- Prevents duplication while storing all user submissions.  
- Displayed in a **dynamic table** with S.No, URL, Result, and AI Analysis.

---

### 🚀 Additional Features
- **Tabs for clean navigation** between URL detector, QR code detector, and database.  
- **User-controlled Deep Scan** ensures AI visits pages only when requested.  
- **Humanized feedback**: structural issues flagged first, followed by AI evaluation for more accurate phishing detection.  
- Compatible with both **desktop and mobile browsers**.

---

## Development Journey
1. **Initial Stage**: Built a basic **rule-based URL detector** to check common phishing patterns.  
2. **AI Integration**: Incorporated **Gemini API** to detect sophisticated phishing techniques.  
3. **Deep Scan Feature**: Added safe HTML content fetching for advanced detection without executing scripts.  
4. **QR Code Module**: Extended the system to handle **QR code detection** via camera or upload.  
5. **Database System**: Created **SQLite database** to track scanned URLs and results dynamically.  
6. **UI & UX Improvements**: Designed **tabbed interface**, dynamic tables, and user feedback messages.  

---

## Technologies Used
- **Python 3.11**
- **Streamlit**: Frontend and interface
- **OpenCV & PIL**: QR code image processing
- **Gemini API**: AI analysis
- **BeautifulSoup & Requests**: Web content fetching
- **SQLite**: Database storage

---

## How to Run
1. Clone the repository:
```bash
git clone <repository_url>

Install dependencies:
pip install -r requirements.txt

Run the Streamlit app:
streamlit run main.py

Open the browser and navigate through the tabs to:
Analyze URLs
Scan QR codes
View the database of scanned links
Future Enhancements
Risk Scoring: Assign probability-based risk levels to URLs.
Search & Filter in Database: Easily search by URL or filter Safe/Suspicious results.
Advanced UI: Color-coded badges, card-style displays, and better mobile responsiveness.
Domain Age Integration: Show domain creation time for additional security context.
