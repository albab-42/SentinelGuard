let emails = [];

function extractEmailData() {
  // Select all email rows in the inbox
  const emailRows = document.querySelectorAll('tr.zA'); 

  emailRows.forEach(email => {
    const subject = email.querySelector('span.bog')?.textContent || 'No Subject';
    const sender = email.querySelector('span.yP, span.zF')?.textContent || 'Unknown Sender';
    const snippet = email.querySelector('span.y2')?.textContent.trim() || 'No Snippet';
    const date = email.querySelector('td.xW span')?.getAttribute('title') || 'No Date';

    // Push extracted data into emails array
    emails.push({
      subject: subject,
      sender: sender,
      snippet: snippet,
      date: date
    });
  });

  // Send email data to the background script for further processing
  chrome.runtime.sendMessage({ action: 'captureEmails', emails: emails });
}

// Run the function when the page is fully loaded
window.onload = extractEmailData;