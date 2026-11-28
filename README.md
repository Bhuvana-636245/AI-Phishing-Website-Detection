# PhishGuard AI – AI-Powered Phishing Website Detection

PhishGuard AI is a machine learning-based web application designed to identify potentially phishing and legitimate website URLs. It uses a trained Random Forest classifier, URL feature extraction, and Google Safe Browsing integration to analyze suspicious websites.

The application provides separate administrator and regular user accounts, URL scanning, scan history, threat analysis, and security monitoring.

## 1. Project Overview

Phishing websites are designed to trick users into sharing sensitive information such as login credentials and personal details.

PhishGuard AI helps identify potentially harmful websites by analyzing URL characteristics and applying a trained machine learning model.

The application provides a web-based interface where users can submit URLs and view their scan results.

## 2. Features

### User Management
- User registration and login.
- Separate administrator and regular user roles.
- Secure password hashing.
- Session-based authentication.
- Protected application pages.

### URL Scanning
- Accepts website URLs for analysis.
- Extracts URL-based features.
- Predicts whether a URL is potentially phishing or legitimate.
- Displays prediction results, confidence, and risk information.
- Integrates Google Safe Browsing for additional threat checking.

### Scan History
- Stores URL scanning records in MongoDB.
- Allows regular users to view their own scan history.
- Allows administrators to view scan records from different users.
- Displays usernames associated with scan records.

### Dashboard and Monitoring
- Displays application statistics.
- Provides threat analysis information.
- Includes threat intelligence information.
- Provides API documentation.

## 3. Technologies Used

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Flask | Web application framework |
| HTML | Web page structure |
| CSS | User interface styling |
| MongoDB | Database management |
| PyMongo | MongoDB connectivity |
| Scikit-learn | Machine learning |
| Random Forest | URL classification |
| Pandas | Dataset processing |
| Joblib | Model loading and storage |
| Flask-Bcrypt | Password hashing |
| Flask-WTF | CSRF protection |
| Flask-Limiter | Login rate limiting |
| Google Safe Browsing API | Additional website threat checking |
| mkcert | Local HTTPS certificate generation |

## 4. Machine Learning Model

PhishGuard AI uses a trained Random Forest classifier to classify website URLs.

The model analyzes 16 URL-based features:

1. URL length
2. IP address presence
3. Dot count
4. HTTPS flag
5. URL entropy
6. Token count
7. Subdomain count
8. Query parameter count
9. TLD length
10. Path length
11. Hyphen presence in domain
12. Number of digits
13. TLD popularity
14. Suspicious file extension
15. Domain name length
16. Percentage of numeric characters

### Classification

| Model Class | Prediction |
|---|---|
| 0 | Phishing |
| 1 | Legitimate |

The trained model is stored in:

`models/phishing_model.pkl`

The application loads this model to predict the category of submitted URLs.

**Note:** Machine learning predictions are not guaranteed to identify every phishing website.

## 5. Project Structure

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
├── .env.example
├── .gitignore
└── README.md
```

## 6. Installation and Setup

Follow these steps to run the project locally.

### Step 1: Clone the Repository

```bash
git clone https://github.com/Bhuvana-636245/AI-Phishing-Website-Detection.git
```

Navigate to the project directory:

```bash
cd AI-Phishing-Website-Detection
```

### Step 2: Create a Virtual Environment

```bash
python -m venv venv
```

Activate the virtual environment in Windows PowerShell:

```powershell
venv\Scripts\Activate.ps1
```

### Step 3: Install Dependencies

```bash
python -m pip install --upgrade pip
```

```bash
pip install -r requirements.txt
```

### Step 4: Configure Environment Variables

Create a `.env` file in the project root directory.

Use `.env.example` as a reference and configure the required values:

```env
FLASK_SECRET_KEY=replace_with_a_random_secret_key
MONGO_URI=mongodb://localhost:27017/
ADMIN_EMAIL=admin@example.com
GOOGLE_SAFE_BROWSING_API_KEY=replace_with_your_api_key
COOKIE_SECURE=true
```

Replace the example values with your own configuration.

**Important:**
- Use a valid MongoDB connection string.
- Configure a strong Flask secret key.
- Provide a valid Google Safe Browsing API key if using that integration.
- Never upload your actual `.env` file to GitHub.

The application uses the MongoDB database named `PhishGuardAI`.

### Step 5: Configure Local HTTPS

The application supports HTTPS during local development using mkcert.

Install mkcert on your system and run:

```powershell
mkcert -install
```

Create the certificate directory:

```powershell
New-Item -ItemType Directory -Force -Path certs
```

Generate the local certificates:

```powershell
mkcert -cert-file certs/localhost.pem -key-file certs/localhost-key.pem localhost 127.0.0.1 ::1
```

The generated certificates are stored inside the `certs` directory.

### Step 6: Create the Administrator Account

Run:

```powershell
flask --app web_app create-admin
```

Follow the prompts to configure the administrator username and password.

The administrator email must match the configured `ADMIN_EMAIL`.

### Step 7: Run the Application

Start the Flask application:

```bash
python web_app.py
```

Open the application in your browser:

`https://127.0.0.1:5001`

## 7. Application Modules

| Module | Description |
|---|---|
| Dashboard | Displays application statistics and security information. |
| URL Scanner | Analyzes submitted website URLs. |
| Scan History | Displays saved URL scan records. |
| Threat Analysis | Presents threat analysis information. |
| Threat Intelligence | Displays threat-related information. |
| API Documentation | Provides information about the scanning API. |
| About | Displays project information. |

## 8. Database

The application uses MongoDB with the database name:

`PhishGuardAI`

The database manages information related to:

- User accounts
- URL scan history
- Threat reports
- Security alerts

User account information and scan records are managed through the database.

## 9. Security Measures

PhishGuard AI incorporates several security measures:

- Password hashing using Flask-Bcrypt.
- CSRF protection using Flask-WTF.
- Login rate limiting using Flask-Limiter.
- Secure session cookie configuration.
- Environment-based configuration for sensitive values.
- Role-based access control.
- HTTPS support for local development.
- Protection of authenticated application pages.

The built-in Flask development server is intended for local development and testing, not production deployment.

## 10. Future Enhancements

- Improve phishing detection using additional datasets.
- Enhance model performance and evaluation.
- Add more threat intelligence sources.
- Improve reporting and visualization.
- Deploy the application using a production-ready hosting environment.

## 11. Disclaimer

PhishGuard AI is developed for educational and research purposes.

The application provides automated URL analysis to help identify potentially suspicious websites. Its predictions should not be treated as a guarantee that a website is safe or malicious.

Users should exercise caution when accessing unfamiliar websites and sharing sensitive information.

## 12. Author

**Bhuvana G N**

B.Tech – Information Security

GitHub: https://github.com/Bhuvana-636245