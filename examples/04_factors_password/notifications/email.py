import logging
import os

import httpx

logger = logging.getLogger(__name__)


# --8<-- [start:send]
async def send_email(email: str, subject: str, text: str) -> None:
    try:
        async with httpx.AsyncClient() as client:
            response = await client.post(
                "https://api.resend.com/emails",
                headers={"Authorization": f"Bearer {os.environ['RESEND_API_KEY']}"},
                json={
                    "from": os.environ["EMAIL_FROM"],
                    "to": [email],
                    "subject": subject,
                    "text": text,
                },
            )
            response.raise_for_status()
    except httpx.HTTPError:
        logger.warning("Email delivery failed")


# --8<-- [end:send]
