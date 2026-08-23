const express = require('express');
const cors = require('cors');
const fetch = require('node-fetch');
const pdfParse = require('pdf-parse');
const { RateLimiterMemory } = require('rate-limiter-flexible');

const router = express.Router();

// Rate limiter
const rateLimiter = new RateLimiterMemory({
  points: 10,
  duration: 60,
});

// Regex Patterns
const PATTERNS = {
  'AWS Access Key': /\bAKIA[0-9A-Z]{16}\b/g,
  'AWS Secret Key': /(?i)aws.{0,20}secret.{0,20}["']?([A-Za-z0-9/+=]{40})["']?/g,
  'Generic API Key': /(?i)(api[_\-\s]?key|apikey)\s*[=:]\s*["']?([A-Za-z0-9\-_]{20,})["']?/g,
  'Bearer Token': /(?i)bearer\s+([A-Za-z0-9\-_\.]{20,})/g,
  'OAuth Token': /(?i)(access_token|oauth_token)\s*[=:]\s*["']?([A-Za-z0-9\-_\.]{20,})["']?/g,
  'Private Key Header': /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
  'GitHub Token': /\bghp_[A-Za-z0-9]{36}\b|\bgho_[A-Za-z0-9]{36}\b/g,
  'Google API Key': /\bAIza[0-9A-Za-z\-_]{35}\b/g,
  'Slack Token': /\bxox[baprs]-[0-9A-Za-z\-]{10,48}\b/g,
  'JWT Token': /eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+/g,
  'Password in text': /(?i)(password|passwd|pwd)\s*[=:]\s*["']?([^\s"']{6,})["']?/g,
  'Email Address': /\b[a-zA-Z0-9._%+\-]+@(?!example\.|test\.|foo\.)[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b/g,
  'Phone Number (US)': /\b(\+1[\s\-]?)?\(?\d{3}\)?[\s\-]?\d{3}[\s\-]?\d{4}\b/g,
  'SSN': /\b\d{3}-\d{2}-\d{4}\b/g,
  'Personal Name': /\b([A-Z][a-z]+)\s+([A-Z]\.?\s+)?([A-Z][a-z]+)\b(?=\s*(?:,|\.|NASA|Goddard|JPL|Langley|Ames|Glenn|Marshall|Johnson|Kennedy|Armstrong))/g,
  'Internal IP': /\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b/g,
  'Internal URL/Endpoint': /https?:\/\/(?:internal|intranet|dev|staging|test|uat|admin|localhost|127\.0\.0\.1)[^\s"'<>]{0,100}/g,
  'Database Conn String': /(?i)(mongodb|mysql|postgres|mssql|redis|oracle):\/\/[^\s"'<>]{10,}/g,
  'SMTP Credentials': /(?i)smtp[^\n]{0,50}(password|pass|pwd)[^\n]{0,30}/g,
  'NASA Internal Domain': /\b[a-z0-9\-]+\.nasa\.gov\b(?!\s*(ntrs|sti|technical))/g,
  'Contract Number': /\b(NAS[A\d]\-\d{4,8}|NNX\d{2}[A-Z]{2}\d{3}[A-Z]|80NSSC\d{2}[A-Z]\d{4}[A-Z]?)\b/g,
  'Grant Number': /\bNASA\s+Grant\s+(?:No\.?\s*)?([A-Z0-9\-]{8,})\b/g,
};

// Extract text from PDF
async function extractPDFText(buffer) {
  try {
    const data = await pdfParse(buffer);
    return data.text;
  } catch (error) {
    // Fallback: extract raw text
    const text = buffer.toString('utf8', 0, Math.min(buffer.length, 500000));
    const readable = text.replace(/[^\x20-\x7E\n\r\t]/g, ' ');
    return readable;
  }
}

// Scan content
function scanContent(url, text) {
  const findings = [];
  
  for (const [patternName, pattern] of Object.entries(PATTERNS)) {
    let match;
    const patternCopy = new RegExp(pattern);
    
    while ((match = patternCopy.exec(text)) !== null) {
      const value = match[0];
      
      // Skip noise for emails
      if (patternName === 'Email Address') {
        if (['@example', '@test', '@foo', '@domain', '@email'].some(x => value.toLowerCase().includes(x))) {
          continue;
        }
      }
      
      const contextStart = Math.max(0, match.index - 60);
      const contextEnd = Math.min(text.length, match.index + 60);
      const context = text.substring(contextStart, contextEnd).replace(/\n/g, ' ').trim();
      
      findings.push({
        pattern: patternName,
        value: value.substring(0, 200),
        context: context.substring(0, 300),
        url: url,
      });
    }
  }
  
  return findings;
}

// Process single URL
async function processURL(url) {
  const result = {
    url: url,
    status: 'pending',
    findings: [],
    error: '',
    docSize: 0,
  };
  
  try {
    const response = await fetch(url, {
      headers: {
        'User-Agent': 'Mozilla/5.0 (compatible; NASABugBountyResearch/1.0)',
      },
      timeout: 20000,
    });
    
    if (response.status !== 200) {
      result.status = 'error';
      result.error = `HTTP ${response.status}`;
      return result;
    }
    
    const buffer = await response.buffer();
    result.docSize = buffer.length;
    
    const text = await extractPDFText(buffer);
    
    if (text.trim().length < 50) {
      result.status = 'no_text';
      return result;
    }
    
    const findings = scanContent(url, text);
    result.findings = findings;
    result.status = 'scanned';
    
  } catch (error) {
    result.status = 'error';
    result.error = error.message.substring(0, 80);
  }
  
  return result;
}

// API Routes
router.post('/scan', async (req, res) => {
  try {
    // Rate limiting
    try {
      await rateLimiter.consume(req.ip);
    } catch (error) {
      return res.status(429).json({ 
        error: 'Rate limit exceeded. Please wait before scanning more URLs.' 
      });
    }
    
    const { urls, era = 'all', limit = 0 } = req.body;
    
    if (!urls || !Array.isArray(urls) || urls.length === 0) {
      return res.status(400).json({ error: 'No URLs provided' });
    }
    
    // Filter URLs
    let filteredUrls = urls.filter(u => u && u.startsWith('http'));
    
    // Era filter
    if (era !== 'all') {
      const eraMap = {
        '60s': '196', '70s': '197', '80s': '198',
        '90s': '199', '00s': '200', '10s': '201', '20s': '202'
      };
      const prefix = eraMap[era];
      filteredUrls = filteredUrls.filter(u => new RegExp(`/${prefix}\\d{8}`).test(u));
    }
    
    // Deduplicate
    const seenIds = new Set();
    const uniqueUrls = [];
    for (const url of filteredUrls) {
      const docId = url.match(/(\d{11,})/);
      const key = docId ? docId[1] : require('crypto').createHash('md5').update(url).digest('hex');
      if (!seenIds.has(key)) {
        seenIds.add(key);
        uniqueUrls.push(url);
      }
    }
    
    let scanUrls = uniqueUrls;
    if (limit > 0) {
      scanUrls = scanUrls.slice(0, limit);
    }
    
    // Process URLs
    const results = [];
    const progress = [];
    
    for (let i = 0; i < scanUrls.length; i++) {
      const result = await processURL(scanUrls[i]);
      results.push(result);
      progress.push({
        index: i + 1,
        total: scanUrls.length,
        url: scanUrls[i],
        status: result.status,
        findings: result.findings.length,
      });
    }
    
    // Generate report
    const findingsByType = {};
    let totalFindings = 0;
    
    for (const r of results) {
      for (const f of r.findings) {
        if (!findingsByType[f.pattern]) {
          findingsByType[f.pattern] = [];
        }
        findingsByType[f.pattern].push(f);
        totalFindings++;
      }
    }
    
    res.json({
      scan_timestamp: new Date().toISOString(),
      total_urls_scanned: results.length,
      total_findings: totalFindings,
      findings_by_type: findingsByType,
      results: results,
      progress: progress,
    });
    
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Health check
router.get('/health', (req, res) => {
  res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

module.exports = router;
