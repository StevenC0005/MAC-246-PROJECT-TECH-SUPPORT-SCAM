# Network Traffic Analysis Report

**Project:** Fake Tech Support Scam Simulation and Detection Using Kali Linux  
**Course:** MAC246  
**Role:** Person 3 — Network Traffic Analysis  
**Date:** November 18, 2026

## 1. Introduction

The purpose of this network traffic analysis was to observe how the fake tech support scam simulation communicates over a local network connection. I used Wireshark and Burp Suite to examine HTTP requests and responses between the Flask website and the Python scam detector. I also tested how the application responds when required information is missing.

## 2. Tools Used

- **Kali Linux:** The operating system used to perform the analysis.
- **Wireshark:** Used to capture and examine network packets.
- **Burp Suite:** Used to inspect HTTP requests and responses through a proxy.
- **Flask:** Used to run the simulated tech support website locally.
- **Python Scam Detector:** Analyzed messages and returned classifications, risk scores, and detection indicators.

## 3. Network Environment

The Flask application was running locally at `http://127.0.0.1:5000`.

I used the loopback interface (`lo`) in Wireshark because the website and analysis tools were running on the same Kali Linux machine. The source and destination IP addresses were both `127.0.0.1`.

## 4. Wireshark Findings

I captured 22 packets using the loopback interface and applied the display filter `tcp.port == 5000`.

The capture showed TCP connections and HTTP communication between the browser and Flask server.

I identified a `GET /support` request from source port 34804 to destination port 5000. The captured response was HTTP 304 Not Modified, meaning the browser could reuse its cached version of the page.

I also identified a `POST /analyze` request from source port 34816 to destination port 5000. The request contained JSON data with a message from the simulated warning page.

The detector returned HTTP 200 OK with the following results:

- Classification: Not flagged
- Risk Score: 0
- Indicators: None detected

These results showed that the application successfully exchanged HTTP requests and responses.

## 5. Burp Suite Findings

I configured Burp Suite to use the proxy listener at `127.0.0.1:8080` and sent HTTP requests through it using curl.

The `GET /support` request returned HTTP 200 OK, confirming the support page was accessible.

I then sent a `POST /analyze` request containing the following JSON message:

```json
{
  "message": "Critical virus detected. Official support requires remote access immediately."
}
```

The detector returned HTTP 200 OK with these results:

- Classification: Suspicious
- Risk Score: 95/100
- Indicators: urgency, fear, remote_access, false_authority

Burp Suite allowed me to examine the HTTP headers, JSON request body, and JSON response.

## 6. Input Validation

I tested input validation by sending a POST request to `/analyze` with an empty JSON object.

The server returned HTTP 400 Bad Request with the following response:

```json
{
  "error": "A message is required"
}
```

This showed that the application checks whether a message was provided before processing the request.

## 7. Security Observations

The simulation used unencrypted HTTP on the local machine. Because the traffic was not encrypted, I was able to inspect the HTTP headers and JSON messages using Wireshark and Burp Suite.

I also observed that the detector produced different results depending on the message submitted. The simulated website message was not flagged, while the manually submitted message received a high risk score.

Input validation is important because it helps the application reject requests that do not contain the required information.

This project was an educational simulation, not a real attack. The detector's results do not guarantee that every scam message will be identified correctly.

## 8. Conclusion

This analysis helped me understand how HTTP traffic moves between a web application and its backend detector.

Wireshark allowed me to capture TCP packets and identify HTTP GET and POST requests. Burp Suite allowed me to inspect the actual request and response data.

I also confirmed that the application returned HTTP 200 for valid requests and HTTP 400 when the required message was missing.

Overall, the analysis demonstrated how network traffic inspection can help explain an application's behavior and identify security-related information exchanged over HTTP.


## 9. Network Analysis Evidence

The following files document the network traffic analysis performed using Wireshark and Burp Suite.

### Wireshark Evidence

- `mac246grouplab/wireshark-loopback.png` — Loopback interface used for packet capture.
- `mac246grouplab/wireshark-port5000.png` — HTTP traffic filtered by TCP port 5000.
- `mac246grouplab/wireshark-get-support.png` — GET request to the support page.
- `mac246grouplab/wireshark-post.png` — POST request to the analysis endpoint.
- `mac246grouplab/wireshark-json-request.png` — JSON message submitted for analysis.
- `mac246grouplab/wireshark-json-response.png` — JSON response returned by the detector.

### Burp Suite Evidence

- `mac246grouplab/burp-http-history.png` — Captured HTTP request history.
- `mac246grouplab/burp-get-support.png` — GET request and HTTP headers.
- `mac246grouplab/burp-post-analyze.png` — POST request containing the simulated scam message.
- `mac246grouplab/burp-json-response.png` — Suspicious classification with a risk score of 95/100.
- `mac246grouplab/burp-error-response.png` — HTTP 400 response for missing message input.

### Additional Evidence

- `mac246grouplab/grouplab_part1.png` — Screenshot from the initial project setup.
- `../../analysis/flask-http-traffic.pcapng` — Saved Wireshark packet capture for further examination.

All testing was performed in the local Kali Linux lab environment using the Flask application at `127.0.0.1:5000`.
