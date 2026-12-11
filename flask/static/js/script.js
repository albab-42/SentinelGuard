document.addEventListener("DOMContentLoaded", function () {
    const fileButton = document.getElementById('fileButton');
    const hashButton = document.getElementById('hashButton');
    const urlButton = document.getElementById('urlButton');
  
    const fileSection = document.getElementById('fileSection');
    const hashSection = document.getElementById('hashSection');
    const urlSection = document.getElementById('urlSection');
  
    const uploadButton = document.getElementById('uploadButton');
    const fileInput = document.getElementById('fileInput');
    const loader = document.getElementById('loading');
  
    // Handle tab switching
    fileButton.addEventListener('click', () => {
      switchActiveTab(fileButton, fileSection);
    });
  
    hashButton.addEventListener('click', () => {
      switchActiveTab(hashButton, hashSection);
    });
  
    urlButton.addEventListener('click', () => {
      switchActiveTab(urlButton, urlSection);
    });
  
    // Function to switch active tab
    function switchActiveTab(button, section) {
      document.querySelector('.section.active').classList.remove('active');
      document.querySelector('.section-buttons button.active').classList.remove('active');
      button.classList.add('active');
      section.classList.add('active');
    }
  
    // File upload button click
    uploadButton.addEventListener('click', function () {
      fileInput.click();
    });
  
    // File input change
    fileInput.addEventListener('change', function (event) {
      const selectedFile = event.target.files[0];
      if (selectedFile) {
        handleFileSubmit(selectedFile);
      }
    });
  
    // File upload function
    async function handleFileSubmit(selectedFile) {
      loader.classList.remove('hidden');
      uploadButton.classList.add('hidden');
  
      const formData = new FormData();
      formData.append('file', selectedFile);
  
      try {
        // Same-origin request so the login session cookie is sent.
        const csrf = document.querySelector('meta[name="csrf-token"]').content;
        const response = await fetch('/upload', {
          method: 'POST',
          body: formData,
          credentials: 'same-origin',
          headers: { 'X-CSRFToken': csrf },
        });

        const data = await response.json();
        loader.classList.add('hidden');
        if (!response.ok || response.status === 202 || data.error) {
          uploadButton.classList.remove('hidden');
          alert(data.error || ("Scan failed (HTTP " + response.status + ")."));
          return;
        }
        //alert("File uploaded successfully.");
        localStorage.setItem("analysisData", JSON.stringify(data));
        // Step 2: Navigate the user to the analysis results page (e.g., analysis.html)
        fetch('/stats', {
          method: 'POST',
          headers: {
              'Content-Type': 'application/json',
              'X-CSRFToken': csrf,
          },
          body: JSON.stringify(data),
      })
      .then(data => {
          console.log('Response from server:', data);
          location.href= "/stats"
      })
      .catch((error) => {
          console.error('Error:', error);
      });
        // Handle data received
      } catch (error) {
        console.error("Error uploading file:", error);
        loader.classList.add('hidden');
        alert("Error uploading file.");
      }
    }
  });
  