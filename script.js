document.addEventListener('DOMContentLoaded', () => {
  const scanForm = document.getElementById('scanForm');
  const urlInput = document.getElementById('urlInput');
  const resultContainer = document.getElementById('resultContainer');
  const resultCard = document.getElementById('resultCard');
  const loadingSpinner = document.getElementById('loadingSpinner');
  const resultIcon = document.getElementById('resultIcon');
  const resultStatus = document.getElementById('resultStatus');
  const resultMessage = document.getElementById('resultMessage');

  // Simple heuristic keywords that often indicate suspicious activity in non-standard URLs
  const suspiciousKeywords = ['login', 'verify', 'update', 'account', 'secure', 'bank', 'auth', 'signin'];
  
  scanForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const url = urlInput.value.trim().toLowerCase();
    
    if (!url) return;

    // Reset UI
    resultContainer.classList.remove('hidden');
    resultCard.classList.add('hidden');
    loadingSpinner.classList.remove('hidden');
    
    // Clear previous classes
    resultCard.className = 'result-card hidden';

    // Simulate network request / scanning process
    setTimeout(() => {
      loadingSpinner.classList.add('hidden');
      resultCard.classList.remove('hidden');
      
      const analysis = analyzeURL(url);
      
      // Update UI based on analysis
      if (analysis.level === 'safe') {
        resultCard.classList.add('safe');
        resultIcon.innerHTML = '<i class="fa-solid fa-shield-check"></i>';
        resultStatus.textContent = 'Safe Website';
        resultStatus.className = 'text-green';
        resultMessage.textContent = 'No immediate threats detected. This URL uses secure communication and appears clean.';
      } else if (analysis.level === 'suspicious') {
        resultCard.classList.add('suspicious');
        resultIcon.innerHTML = '<i class="fa-solid fa-triangle-exclamation"></i>';
        resultStatus.textContent = 'Suspicious URL';
        resultStatus.className = 'text-yellow';
        resultMessage.textContent = 'Exercise caution. ' + analysis.reason;
      } else {
        resultCard.classList.add('dangerous');
        resultIcon.innerHTML = '<i class="fa-solid fa-skull-crossbones"></i>';
        resultStatus.textContent = 'Dangerous Website';
        resultStatus.className = 'text-red';
        resultMessage.textContent = 'Warning! ' + analysis.reason;
      }
      
    }, 1500);
  });

  function analyzeURL(url) {
    let level = 'safe';
    let reason = '';
    
    // Force checking without protocol if user didn't type it
    let workingUrl = url;
    if (!workingUrl.startsWith('http')) {
      workingUrl = 'http://' + workingUrl; 
    }

    try {
      const parsedUrl = new URL(workingUrl);
      const host = parsedUrl.hostname;
      const path = parsedUrl.pathname;
      
      // Check 1: HTTPS (Dangerous if plain HTTP and contains sensitive words)
      if (parsedUrl.protocol === 'http:') {
        level = 'suspicious';
        reason = 'Connection is not secure (HTTP). Data transmitted could be intercepted.';
      }

      // Check 2: IP Address instead of domain
      const ipPattern = /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/;
      if (ipPattern.test(host)) {
        level = 'dangerous';
        reason = 'Using an IP address instead of a domain name is highly unusual and often malicious.';
        return { level, reason };
      }

      // Check 3: At symbol in URL
      if (url.includes('@')) {
        level = 'dangerous';
        reason = 'URL contains an "@" symbol, often used to obscure the true destination.';
        return { level, reason };
      }
      
      // Check 4: Suspicious Keywords in host
      const foundHostKeyword = suspiciousKeywords.find(kw => host.includes(kw));
      if (foundHostKeyword) {
        level = 'suspicious';
        reason = `Domain contains sensitive keyword '${foundHostKeyword}'. Verify the brand identity carefully.`;
      }
      
      // Check 5: Hyphenated spam domains / exceedingly long subdomains
      const hostParts = host.split('.');
      if (hostParts.length > 4) {
        level = 'dangerous';
        reason = 'Excessive subdomains detected. Often used in phishing attacks to fake legitimate domains.';
        return { level, reason };
      }
      
      // Check 6: Keyword + HTTP = Dangerous
      if (parsedUrl.protocol === 'http:' && foundHostKeyword) {
        level = 'dangerous';
        reason = `Unsecured connection (HTTP) asking for sensitive data ('${foundHostKeyword}'). Highly likely phishing.`;
        return { level, reason };
      }

    } catch (e) {
      // Invalid URL provided
      level = 'suspicious';
      reason = 'The URL structure appears invalid or malformed.';
    }

    return { level, reason };
  }
});
