import time
import resend

def send_email(email: str, subject: str, html: str, max_retries: int = 3):
    attempt = 0
    while attempt < max_retries:
        try:
            attempt += 1
            print(f"[Send Email Service] Attempt {attempt} to send email to {email}...")
            
            # Call Resend API
            resend.Emails.send({
                "from": "onboarding@resend.dev",
                "to": [email],
                "subject": subject,
                "html": html
            })
            
            print(f"[Send Email Service] Email sent successfully to {email}")
            return
            
        except Exception as e:
            print(f"[Send Email Service] Attempt {attempt} failed with error: {e}")
            if attempt < max_retries:
                # Wait before trying again (exponential backoff: 2s, 4s, etc.)
                sleep_time = 2 ** attempt
                print(f"[Send Email Service] Retrying in {sleep_time} seconds...")
                time.sleep(sleep_time)
            else:
                print("[Send Email Service] All retry attempts failed. Giving up.")