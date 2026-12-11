document.addEventListener('DOMContentLoaded', function() {
    function fetchLiveTraffic() {
        fetch('/live_traffic')
            .then(response => response.json())
            .then(data => {
                const liveTrafficBody = document.getElementById('live-traffic-body');
                liveTrafficBody.innerHTML = ''; // Clear existing data

                data.live_traffic_data.forEach(site => {
                    const row = document.createElement('tr');

                    const urlCell = document.createElement('td');
                    urlCell.textContent = site.url;

                    const statusCell = document.createElement('td');
                    statusCell.textContent = site.is_phishing ? 'Phishing' : 'Safe';

                    const accuracyCell = document.createElement('td');
                    accuracyCell.textContent = site.accuracy_rate !== undefined ? site.accuracy_rate + '%' : 'N/A';

                    const timestampCell = document.createElement('td');
                    const date = new Date(site.timestamp);
                    timestampCell.textContent = isNaN(date.getTime()) ? 'N/A' : date.toLocaleString();

                    row.appendChild(urlCell);
                    row.appendChild(statusCell);
                    row.appendChild(accuracyCell);
                    row.appendChild(timestampCell);

                    liveTrafficBody.appendChild(row);
                });
            })
            .catch(error => console.error('Error fetching live traffic:', error));
    }

    // Fetch live traffic data every 5 seconds
    setInterval(fetchLiveTraffic, 5000);

    // Initial fetch
    fetchLiveTraffic();
});
