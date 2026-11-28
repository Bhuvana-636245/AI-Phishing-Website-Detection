
import os
import logging

from pymongo import MongoClient
from pymongo.errors import PyMongoError
from dotenv import load_dotenv


# ==========================================
# CONFIGURATION
# ==========================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

load_dotenv(os.path.join(BASE_DIR, ".env"))

MONGO_URI = os.getenv("MONGO_URI")

DATABASE_NAME = "PhishGuardAI"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

logger = logging.getLogger(__name__)


# ==========================================
# MONGODB CONNECTION
# ==========================================

if not MONGO_URI:
    raise ValueError(
        "MONGO_URI is missing from the .env file."
    )

client = MongoClient(
    MONGO_URI,
    serverSelectionTimeoutMS=10000,
    connectTimeoutMS=10000,
    socketTimeoutMS=10000,
    retryWrites=True
)

db = client[DATABASE_NAME]


# ==========================================
# COLLECTIONS
# ==========================================

users_collection = db["users"]

scan_history_collection = db["scan_history"]

threat_reports_collection = db["threat_reports"]

security_alerts_collection = db["security_alerts"]


# ==========================================
# DATABASE CONNECTION TEST
# ==========================================

def test_connection():

    try:

        client.admin.command("ping")

        logger.info("MongoDB connected successfully.")

        logger.info(
            "Database: %s",
            DATABASE_NAME
        )

        return True

    except PyMongoError:

        logger.exception(
            "MongoDB connection failed."
        )

        return False


# ==========================================
# DATABASE SHUTDOWN
# ==========================================

def close_connection():

    client.close()

    logger.info("MongoDB connection closed.")


# ==========================================
# APPLICATION START
# ==========================================

if __name__ == "__main__":

    test_connection()
