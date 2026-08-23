# Email Threat Detector (SIH 2026)

This project is an advanced Email Threat Detector built for the Smart India Hackathon (SIH) 2026. It analyzes `.eml` files to detect potential security threats, such as phishing, domain spoofing, impersonation, and fraudulent activities.

## Features

- **Authentication Checks**: Validates SPF, DKIM, and DMARC records to ensure email integrity.
- **Lookalike Domain Detection**: Identifies potential domain spoofing using Levenshtein distance against common brand domains.
- **Phishing Language Analysis**: Scans email body text for urgent or suspicious phrases commonly used in phishing campaigns.
- **URL Analysis**: Detects suspicious URLs, lookalike domains, and IP-based links within the email body.
- **IP Geolocation**: Extracts and geolocates the sender's IP address from the email headers.
- **Risk Scoring**: Calculates an overall risk score and classifies the email as Legitimate, Suspicious, Impersonated, Phishing, or Fraud/BEC.

## Tech Stack

- **Backend**: Python, FastAPI, Uvicorn, Levenshtein, Requests
- **Frontend**: React, Vite, TailwindCSS, Lucide React, Axios

## Project Structure

- `/backend`: Contains the FastAPI application (`main.py`) which exposes the `/analyze` endpoint for `.eml` file uploads.
- `/frontend`: Contains the React web application for uploading `.eml` files and displaying the threat analysis results.
- `/samples`: Contains sample `.eml` files for testing the application.

## Setup Instructions

### Prerequisites
- Node.js (v16+)
- Python 3.8+

### Backend Setup
1. Navigate to the backend directory:
   ```bash
   cd backend
   ```
2. Create and activate a virtual environment:
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows use `venv\Scripts\activate`
   ```
3. Install the required dependencies:
   ```bash
   pip install fastapi uvicorn python-multipart requests Levenshtein
   ```
4. Start the FastAPI server:
   ```bash
   python main.py
   ```
   The backend will run at `http://localhost:8000`.

### Frontend Setup
1. Navigate to the frontend directory:
   ```bash
   cd frontend
   ```
2. Install the dependencies:
   ```bash
   npm install
   ```
3. Start the Vite development server:
   ```bash
   npm run dev
   ```
   The frontend will be accessible at `http://localhost:5173` (or another port provided by Vite).

## Usage
1. Open the frontend application in your browser.
2. Upload a sample `.eml` file from the `samples` directory (or any valid `.eml` file).
3. Wait for the analysis to complete.
4. Review the security indicators, risk score, and final classification.
