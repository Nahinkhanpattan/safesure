from pymongo import MongoClient
from config.config import MONGO_URI, DB_NAME

client = MongoClient(MONGO_URI)
db = client[DB_NAME]

def get_logs():
    return list(db["logs"].find())

def get_alerts():
    return list(db["alerts"].find())

def get_blocked():
    return list(db["blocked_ips"].find())