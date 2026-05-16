from pymongo import MongoClient
from config.config import MONGO_URI, DB_NAME

client = MongoClient(MONGO_URI)
db = client[DB_NAME]

logs_collection = db["logs"]
alerts_collection = db["alerts"]
blocked_collection = db["blocked_ips"]