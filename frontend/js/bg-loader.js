// Import necessary scripts for Random Forest and phishing detection
try {
    importScripts('randomforest.js', 'background.js');
} catch (e) {
    console.error('Error loading background scripts:', e);
}

// Set to keep track of captured request identifiers
const capturedUrls = new Set();

// Function to send details to the server (with timeout handling)
async function sendDetailsToServer(payload) {
    console.log('Payload:', payload);

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 5000); // Set a timeout for 5 seconds

    try {
        const response = await fetch('http://127.0.0.1:5000/capture', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
            signal: controller.signal
        });
        clearTimeout(timeoutId);
        if (!response.ok) {
            throw new Error(`Server responded with status ${response.status}`);
        }
        const data = await response.json();
        console.log('Server response:', data.status);
    } catch (error) {
        if (error.name === 'AbortError') {
            console.error('Request timed out');
        } else {
            console.error('Error sending combined details:', error);
        }
    }
}

// Function to build a payload with traffic details
function getPayload(details, tabInfo = 'Unknown Tab') {
    const sourceIp = details.ip || 'Unavailable';
    const timestamp = new Date(details.timeStamp).toISOString();
    const methodType = details.method || 'Unknown';
    let userAgent = 'Unknown';
    let cookies = 'Unknown';

    if (details.requestHeaders) {
        const userAgentHeader = details.requestHeaders.find(header => header.name.toLowerCase() === 'user-agent');
        const cookiesHeader = details.requestHeaders.find(header => header.name.toLowerCase() === 'cookie');
        userAgent = userAgentHeader?.value || 'Unknown';
        cookies = cookiesHeader?.value || 'Unknown';
    }

    let contentType = 'Unknown';
    let contentLength = 'Unknown';
    if (details.responseHeaders) {
        const contentTypeHeader = details.responseHeaders.find(header => header.name.toLowerCase() === 'content-type');
        const contentLengthHeader = details.responseHeaders.find(header => header.name.toLowerCase() === 'content-length');
        contentType = contentTypeHeader?.value || 'Unknown';
        contentLength = contentLengthHeader?.value || 'Unknown';
    }

    const referrer = details.originUrl || 'Unavailable';
    const responseTime = details.startTime ? (details.timeStamp - details.startTime) : 'Unknown';
    const statusText = details.statusLine || 'Unavailable';
    const protocol = details.protocol || 'Unknown';
    const cacheControlHeader = details.responseHeaders ? details.responseHeaders.find(header => header.name.toLowerCase() === 'cache-control') : null;
    const cacheControl = cacheControlHeader ? cacheControlHeader.value : 'Unavailable';

    return {
        methodType,
        url: details.url,
        sourceIp,
        destinationIp: details.initiator || 'Unknown',
        userAgent,
        responseStatus: details.statusCode,
        contentType,
        referrer,
        timestamp,
        responseTime,
        statusText,
        protocol,
        cacheControl,
        cookies,
        tab: tabInfo
    };
}

// Capture and send traffic data, using webRequest API
chrome.webRequest.onCompleted.addListener(
    async function (details) {
        const isSMTP = details.initiator && details.initiator.includes(':25');  // Check for SMTP

        // Capture the request identifier (URL + method + requestId)
        const requestIdentifier = `${details.method}:${details.url}:${details.requestId || ''}`;

        // Check if the request has already been captured
        if (!capturedUrls.has(requestIdentifier)) {
            capturedUrls.add(requestIdentifier); // Mark this request as captured

            // Prepare the traffic data
            chrome.tabs.get(details.tabId, async function (tab) {
                const tabInfo = tab ? tab.title : 'Unknown Tab';
                const payload = getPayload(details, tabInfo);

                // Send payload to the server
                await sendDetailsToServer(payload);
            });
        } else {
            console.log('Traffic already captured for this request; skipping:', requestIdentifier);
        }
    },
    { urls: ["<all_urls>"] }
);

// Listen for messages from the content script (emails, phishing detection, etc.)
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.action === 'captureEmails') {
        // Fetch emails from the Flask backend
        fetch('http://127.0.0.1:5000/fetch_emails', {
            method: 'GET',
            headers: {
                'Content-Type': 'application/json',
                // Include any necessary headers for authentication, if required
            }
        })
            .then(response => response.json())
            .then(data => {
                console.log('Emails successfully captured:', data);
                // Process the fetched emails and handle phishing alerts here
                data.emails.forEach(email => {
                    if (email.is_phishing) {
                        // Alert user about phishing email
                        alert(`Phishing email detected from: ${email.from}`);
                    }
                });
            })
            .catch(error => {
                console.error('Error capturing emails:', error);
            });
    }
});
