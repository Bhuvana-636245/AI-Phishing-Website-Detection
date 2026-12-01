# PhishGuard AI – AI-Powered Phishing Website Detection

PhishGuard AI is a machine learning-based web application designed to identify potentially phishing and legitimate website URLs. It uses a trained Random Forest classifier, URL feature extraction, and Google Safe Browsing integration to help analyze suspicious websites.

The application provides separate admin and regular user accounts, URL scanning, scan history, threat analysis, and security monitoring.

## Features

- **AI-Based URL Detection:** Classifies URLs as Phishing or Legitimate using a trained Random Forest model.
- **URL Feature Extraction:** Extracts URL characteristics for machine learning analysis.
- **User Authentication:** Supports user registration, login, and logout.
- **Password Security:** Uses bcrypt password hashing.
- **Role-Based Access:** Supports regular users and administrators.
- **URL Scanner:** Allows users to analyze website URLs.
- **Scan History:** Users can view their own scan records.
- **Admin Monitoring:** Administrators can view scan records from all users, including usernames.
- **Threat Analysis:** Provides information about detected threats.
- **Google Safe Browsing:** Integrates external URL threat checking when configured.
- **API Support:** Provides an API endpoint for URL scanning.
- **HTTPS:** Supports secure local access using mkcert certificates.
- **Security Controls:** Includes CSRF protection, login rate limiting, and secure session cookie settings.

## Technologies Used

| Category | Technologies |
|---|---|
| Programming Language | Python |
| Backend | Flask |
| Frontend | HTML, CSS |
| Database | MongoDB |
| Machine Learning | Random Forest Classifier |
| Data Processing | Pandas, NumPy |
| Machine Learning Library | Scikit-learn |
| Model Storage | Joblib |
| Authentication | Flask-Bcrypt |
| Security | Flask-WTF, Flask-Limiter |
| External Security Service | Google Safe Browsing API |

## Project Structure

```text
AI-Phishing-Website-Detection/
│
├── dataset/
│   └── cleaned_url_features.csv
│
├── models/
│   └── phishing_model.pkl
│
├── static/
│   └── css/
│       └── style.css
│
├── templates/
│   ├── about.html
│   ├── analysis.html
│   ├── api_docs.html
│   ├── base.html
│   ├── dashboard.html
│   ├── history.html
│   ├── index.html
│   ├── intelligence.html
│   ├── login.html
│   ├── register.html
│   └── scanner.html
│
├── database.py
├── feature_extraction.py
├── train_model.py
├── test_model.py
├── web_app.py
├── requirements.txt
├── .gitignore
└── README.md
```

## Machine Learning Model

PhishGuard AI uses a trained Random Forest classifier to classify website URLs.

The model uses 16 URL-based features, including:

- URL length
- IP address presence
- Number of dots
- HTTPS indicator
- URL entropy
- Token count
- Subdomain count
- Query parameter count
- TLD length
- Path length
- Hyphen presence in domain
- Number of digits
- TLD popularity
- Suspicious file extension
- Domain name length
- Percentage of numeric characters

### Model Classification

| Class | Prediction |
|---|---|
| 0 | Phishing |
| 1 | Legitimate |

The model is stored in `models/phishing_model.pkl`.

Predictions are based on the trained model and should not be treated as a guarantee that a website is safe.

## Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/Bhuvana-636245/AI-Phishing-Website-Detection.git
```

Navigate into the project folder:

```bash
cd AI-Phishing-Website-Detection
```

### 2. Create a Virtual Environment

```bash
python -m venv venv
```

Activate it on Windows:

```powershell
.\venv\Scripts\Activate.ps1
```

### 3. Install Dependencies

```bash
python -m pip install -r requirements.txt
```

### 4. Configure Environment Variables

Create a `.env` file in the project root directory.

Add the following configuration:

```env
FLASK_SECRET_KEY=replace_with_a_random_secret_key
MONGO_URI=replace_with_your_mongodb_connection_string
ADMIN_EMAIL=your_admin_email@example.com
GOOGLE_SAFE_BROWSING_API_KEY=your_google_api_key
COOKIE_SECURE=true
```

**Important:**
- Replace the placeholder values with your own configuration.
- A valid MongoDB connection string is required.
- `FLASK_SECRET_KEY` and `MONGO_URI` are required.
- `ADMIN_EMAIL` must be configured before creating the administrator account.
- Configure a Google Safe Browsing API key to enable the external checking integration.
- Never upload `.env` or expose API keys, passwords, or private credentials on GitHub.

### 5. Generate Local HTTPS Certificates

Install mkcert and install its local certificate authority:

```bash
mkcert -install
```

Create a certificates directory:

```powershell
New-Item -ItemType Directory -Force -Path certs
```

Generate certificates:

```powershell
mkcert -cert-file certs/localhost.pem -key-file certs/localhost-key.pem localhost 127.0.0.1 ::1
```

The application uses these certificates for local HTTPS.

### 6. Create the Administrator Account

Run:

```bash
flask --app web_app create-admin
```

Follow the prompts to enter the configured administrator email, password, and username.

### 7. Start the Application

Run:

```bash
python web_app.py
```

Open the application in your browser:

```text
https://127.0.0.1:5001
```

## Application Modules

| Module | Description |
|---|---|
| Dashboard | Displays application statistics and security information. |
| URL Scanner | Analyzes submitted website URLs. |
| Scan History | Displays saved URL scan records. |
| Threat Analysis | Presents threat analysis information. |
| Threat Intelligence | Displays threat-related information. |
| API Documentation | Provides information about the scanning API. |
| About | Displays project information. |

## Database

The application uses MongoDB with the database name:

`PhishGuardAI`

The database contains collections for:

- Users
- Scan History
- Threat Reports
- Security Alerts

User account information and scan records are managed through the database.

## Security

PhishGuard AI incorporates several security measures:

- Password hashing using bcrypt.
- CSRF protection using Flask-WTF.
- Login rate limiting using Flask-Limiter.
- Secure session cookie configuration.
- Environment-based configuration for sensitive values.
- Role-based access control.
- HTTPS support for local development.

The built-in Flask development server is intended for local development and testing, not production deployment.

## Future Enhancements

- Improve phishing detection using additional datasets.
- Enhance model performance and evaluation.
- Add more threat intelligence sources.
- Improve reporting and visualization.
- Deploy the application using a production-ready hosting environment.

## Disclaimer

This project is developed for educational and cybersecurity research purposes. Machine learning predictions and external threat checks may not identify every malicious website. Users should exercise caution when visiting unfamiliar websites.

## Author

**Bhuvana G N**
**Mohan U C**

B.Tech – Information Security

GitHub: [Bhuvana-636245](https://github.com/Bhuvana-636245)