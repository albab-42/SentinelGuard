const socket = io();

document.getElementById('train-button').addEventListener('click', function() {
    fetch('/train', { method: 'POST' })
        .then(response => response.json())
        .then(data => {
            console.log(data);
            document.getElementById('progress').textContent = 'Training started...';
            document.getElementById('data').textContent = '';
        })
        .catch(error => console.error('Error:', error));
});

socket.on('training_progress', function(data) {
    document.getElementById('progress').textContent = `Training progress: ${data.progress}%`;
    document.getElementById('data').textContent = `Data being trained: ${data.data}`;
});

document.getElementById('prediction-form').addEventListener('submit', function(event) {
    event.preventDefault();
    
    const feature1 = document.getElementById('feature1').value;
    const feature2 = document.getElementById('feature2').value;
    const feature3 = document.getElementById('feature3').value;
    const feature4 = document.getElementById('feature4').value;

    const data = {
        feature1: parseFloat(feature1),
        feature2: parseFloat(feature2),
        feature3: parseFloat(feature3),
        feature4: parseFloat(feature4)
    };

    fetch('/predict', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json'
        },
        body: JSON.stringify(data)
    })
    .then(response => response.json())
    .then(result => {
        const resultDiv = document.getElementById('result');
        if (result.error) {
            resultDiv.textContent = 'Error: ' + result.error;
        } else {
            resultDiv.textContent = 'Prediction: ' + result.prediction;
        }
    })
    .catch(error => {
        console.error('Error:', error);
    });
});
