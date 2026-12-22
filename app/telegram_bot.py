"""Start the FraudShield Telegram bot:  .venv\\Scripts\\python.exe -m app.telegram_bot"""

from app.db import initialize_database
from app.services.telegram_bot import run

if __name__ == "__main__":
    initialize_database()
    print("FraudShield Telegram bot is running. Press Ctrl+C to stop.")
    run()
