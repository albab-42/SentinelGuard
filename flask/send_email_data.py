import requests

# Sample email data
email_data = {
    "from": "example@example.com",
    "subject": "This is a test email",
    "date": "2024-06-11 10:00:00",
    "text": """
    Subject: failure notice
    Hi, this is the qmail-send program at mail-03.cdsnet.net.
    I'm afraid I wasn't able to deliver your message to the following addresses.
    This is a permanent error; I've given up. Sorry it didn't work out.
    Sorry, I couldn't find any host named bb.internetcds.com. (#5.1.2)
    ...
    """
}

# Send POST request to /capture_email endpoint
response = requests.post("http://localhost:5000/capture_email", json=email_data)

# Print the response
print(response.json())