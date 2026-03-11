document.addEventListener('DOMContentLoaded', function () {
    setupEventListeners();
    loadStatistics();
});

function setupEventListeners() {
    document.getElementById('analyzeBtn').addEventListener('click', performAnalysis);
    document.getElementById('searchInput').addEventListener('keypress', e => {
        if (e.key === 'Enter') {
            e.preventDefault();
            performAnalysis();
        }
    });

    // Add real-time data type detection
    document.getElementById('searchInput').addEventListener('input', detectDataType);
    document.getElementById('clearResultsBtn').addEventListener('click', clearResults);

    // Add download button listener - with error handling
    const downloadBtn = document.getElementById('downloadReportBtn');
    if (downloadBtn) {
        downloadBtn.addEventListener('click', downloadPDFReport);
    }

    document.querySelector('.close-btn').addEventListener('click', hideError);

    // File upload listeners
    document.getElementById('fileInput').addEventListener('change', handleFileSelection);
    document.getElementById('fileUploadForm').addEventListener('submit', handleFileUpload);
}

// File upload functions
function handleFileSelection(event) {
    const file = event.target.files[0];
    const fileName = document.getElementById('fileName');
    const uploadBtn = document.getElementById('uploadBtn');

    if (file) {
        // Check file size (32MB limit)
        const maxSize = 32 * 1024 * 1024; // 32MB
        if (file.size > maxSize) {
            showError('File too large. Maximum size is 32MB.');
            event.target.value = '';
            fileName.textContent = '';
            uploadBtn.disabled = true;
            return;
        }

        fileName.textContent = `Selected: ${file.name} (${formatFileSize(file.size)})`;
        uploadBtn.disabled = false;
    } else {
        fileName.textContent = '';
        uploadBtn.disabled = true;
    }
}

async function handleFileUpload(event) {
    event.preventDefault();

    const fileInput = document.getElementById('fileInput');
    const file = fileInput.files[0];

    if (!file) {
        showError('Please select a file to upload.');
        return;
    }

    showLoading('Uploading and analyzing file...');

    try {
        const formData = new FormData();
        formData.append('file', file);

        const response = await fetch('/upload_file', {
            method: 'POST',
            body: formData
        });

        const result = await response.json();
        hideLoading();

        if (!response.ok || result.error) {
            throw new Error(result.error || `HTTP error! Status: ${response.status}`);
        }

        // Store the report data for download
        currentReportData = { indicator: result.filename, ...result };

        // Render the file analysis report
        renderFileReport(result);
        renderVerdict({
            type: 'hash',
            virustotal: result.virustotal,
            otx: result.otx
        });
        loadStatistics();

        // Reset form
        fileInput.value = '';
        document.getElementById('fileName').textContent = '';
        document.getElementById('uploadBtn').disabled = true;

    } catch (error) {
        hideLoading();
        showError(`File upload failed: ${error.message}`);
    }
}

function formatFileSize(bytes) {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

function renderFileReport(data) {
    const resultsContent = document.getElementById('resultsContent');
    resultsContent.innerHTML = '';
    document.getElementById('resultsSection').style.display = 'block';

    const vtData = data.virustotal;
    const otxData = data.otx;

    const vtVendorsHtml = vtData.vendors && vtData.vendors.length > 0 ?
        vtData.vendors.map(v => `<div class="vendor-detection"><strong>${v.vendor}:</strong> ${v.result}</div>`).join('') :
        '<div class="no-detections">No malicious detections found.</div>';

    const otxHtml = otxData.error ?
        `<div class="error-message">${otxData.error}</div>` :
        `<div class="otx-info">
            <p><strong>Pulses:</strong> ${otxData.pulses !== undefined ? otxData.pulses : 'N/A'}</p>
            <p><strong>Reputation:</strong> ${otxData.reputation !== undefined ? otxData.reputation : 'N/A'}</p>
         </div>`;

    const cardHTML = `
        <div class="report-card file-result">
            <div class="card-header">
                <h3><i class="fas fa-file"></i> File Analysis: ${data.filename}</h3>
                <span class="analysis-type">FILE UPLOAD</span>
            </div>
            <div class="card-body">
                <div class="file-info">
                    <p><strong>File Hash (SHA256):</strong> <code>${data.file_hash}</code></p>
                    <p><strong>File Size:</strong> ${formatFileSize(data.file_size)}</p>
                    <p><strong>Analysis Saved:</strong> ${data.analysis_saved ? 'Yes' : 'No'}</p>
                </div>
                
                <div class="analysis-section">
                    <h4><i class="fas fa-shield-virus"></i> VirusTotal Analysis</h4>
                    <div class="detection-summary">
                        <span class="detection-count ${vtData.malicious_count > 0 ? 'malicious' : 'clean'}">
                            ${vtData.malicious_count} malicious detections
                        </span>
                    </div>
                    ${vtVendorsHtml}
                </div>
                
                <div class="analysis-section">
                    <h4><i class="fas fa-search"></i> AlienVault OTX</h4>
                    ${otxHtml}
                </div>
            </div>
        </div>
    `;

    resultsContent.innerHTML = cardHTML;
}

// Real-time data type detection function
function detectDataType() {
    const input = document.getElementById('searchInput').value.trim();
    const indicator = document.getElementById('dataTypeIndicator');
    const typeText = document.getElementById('dataTypeText');

    if (!input) {
        indicator.style.display = 'none';
        return;
    }

    let dataType = '';

    // IPv4 detection
    if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(input)) {
        dataType = 'IP - IPv4';
    }
    // IPv6 detection (simplified patterns)
    else if (/^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$/.test(input) ||
        /^::1$/.test(input) ||
        /^([0-9a-fA-F]{1,4}:){1,7}:$/.test(input) ||
        /^::[0-9a-fA-F]{1,4}/.test(input) ||
        /^([0-9a-fA-F]{0,4}:){2,6}[0-9a-fA-F]{1,4}$/.test(input)) {
        dataType = 'IP - IPv6';
    }
    // Hash detection
    else if (/^[a-fA-F0-9]{32}$/.test(input)) {
        dataType = 'File Hash - MD5';
    }
    else if (/^[a-fA-F0-9]{40}$/.test(input)) {
        dataType = 'File Hash - SHA1';
    }
    else if (/^[a-fA-F0-9]{64}$/.test(input)) {
        dataType = 'File Hash - SHA256';
    }
    else if (/^[a-fA-F0-9]{96}$/.test(input)) {
        dataType = 'File Hash - SHA384';
    }
    else if (/^[a-fA-F0-9]{128}$/.test(input)) {
        dataType = 'File Hash - SHA512';
    }
    // Domain detection
    else if (/^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}$/.test(input)) {
        dataType = 'Domain';
    }
    else {
        dataType = 'Unknown format';
    }

    if (dataType) {
        typeText.textContent = `Detected: ${dataType}`;
        indicator.style.display = 'block';
    } else {
        indicator.style.display = 'none';
    }
}

let currentReportData = null;

async function performAnalysis() {
    const indicator = document.getElementById('searchInput').value.trim();

    if (!indicator) {
        showError('Please enter an IP, domain, or file hash.');
        return;
    }

    showLoading('Analyzing...');

    try {
        const response = await fetch('/analyze', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ indicator })
        });

        const result = await response.json();
        hideLoading();

        if (!response.ok || result.error) {
            throw new Error(result.error || `HTTP error! Status: ${response.status}`);
        }

        // Store the report data for download
        currentReportData = { indicator, ...result };

        renderReport(result);
        renderVerdict(result);
        loadStatistics();

    } catch (error) {
        hideLoading();
        showError(`Analysis failed: ${error.message}`);
    }
}
function determineThreatStatus(data) {
    if (data.type === 'ip') {
        if (data.abuseipdb && data.abuseipdb.confidence_score > 75) return 'MALICIOUS';
        if (data.virustotal && data.virustotal.malicious_count > 3) return 'MALICIOUS';
        if (data.abuseipdb && data.abuseipdb.confidence_score > 25) return 'SUSPICIOUS';
        if (data.virustotal && data.virustotal.malicious_count > 0) return 'SUSPICIOUS';
        return 'CLEAN';
    } else if (data.type === 'domain' || data.type === 'hash') {
        if (data.virustotal && data.virustotal.malicious_count > 3) return 'MALICIOUS';
        if (data.virustotal && data.virustotal.malicious_count > 0) return 'SUSPICIOUS';
        return 'CLEAN';
    }
    return 'UNKNOWN';
}
function renderVerdict(data) {
    const verdictEl = document.getElementById('verdictBadge');
    if (!verdictEl) return;

    const status = determineThreatStatus(data);

    verdictEl.textContent = status;
    verdictEl.className = 'verdict-badge';

    if (status === 'MALICIOUS') {
        verdictEl.classList.add('verdict-malicious');
    } else if (status === 'SUSPICIOUS') {
        verdictEl.classList.add('verdict-suspicious');
    } else {
        verdictEl.classList.add('verdict-clean');
    }

    verdictEl.style.display = 'inline-block';
}
// Helper function to get impact description
function getImpactDescription(type, status) {
    if (status === 'MALICIOUS') {
        if (type === 'ip') return 'Potential malicious activity, network compromise, or data exfiltration';
        if (type === 'domain') return 'Possible phishing, malware hosting, or command & control infrastructure';
        if (type === 'hash') return 'Possible malware infection, data theft, or system compromise';
    } else if (status === 'SUSPICIOUS') {
        if (type === 'ip') return 'Potentially unwanted behavior, requires monitoring';
        if (type === 'domain') return 'Suspicious activity detected, recommend further investigation';
        if (type === 'hash') return 'Potentially unwanted program or suspicious file behavior';
    }
    return 'No immediate threat detected, monitor for changes';
}

// Helper function to get input type description
function getInputTypeDescription(indicator, type) {
    if (type === 'ip') {
        if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(indicator)) return 'IPv4';
        return 'IPv6';
    } else if (type === 'domain') {
        return 'Domain';
    } else if (type === 'hash') {
        if (indicator.length === 32) return 'MD5';
        if (indicator.length === 40) return 'SHA1';
        if (indicator.length === 64) return 'SHA256';
        if (indicator.length === 96) return 'SHA384';
        if (indicator.length === 128) return 'SHA512';
        return 'Hash';
    }
    return 'Unknown';
}

// PDF Download function with new format
function downloadPDFReport() {
    if (!currentReportData) {
        showError('No report data available for download.');
        return;
    }

    try {
        const { jsPDF } = window.jspdf;
        const doc = new jsPDF();

        // Set up document properties
        let yPosition = 20;
        const pageWidth = doc.internal.pageSize.width;
        const margin = 20;
        const contentWidth = pageWidth - (margin * 2);

        // Header Section
        doc.setFontSize(20);
        doc.setFont('helvetica', 'bold');
        doc.text('Threat Intelligence Report', margin, yPosition);
        yPosition += 10;

        doc.setFontSize(14);
        doc.setFont('helvetica', 'normal');
        yPosition += 15;

        // Generation info
        doc.setFontSize(12);
        const now = new Date();
        doc.text(`Generated: ${now.toLocaleDateString('en-GB')} ${now.toLocaleTimeString()}`, margin, yPosition);
        yPosition += 8;
        doc.text(`Analysis Type: ${currentReportData.type.toUpperCase()}`, margin, yPosition);
        yPosition += 15;

        // Target Analysis Section
        doc.setFontSize(14);
        doc.setFont('helvetica', 'bold');
        doc.text('Target Analysis', margin, yPosition);
        yPosition += 10;

        doc.setFontSize(11);
        doc.setFont('helvetica', 'normal');
        doc.text(`Processed Target: ${currentReportData.indicator}`, margin, yPosition);
        yPosition += 6;
        doc.text(`Input Type: ${getInputTypeDescription(currentReportData.indicator, currentReportData.type)}`, margin, yPosition);
        yPosition += 6;

        const status = determineThreatStatus(currentReportData);
        doc.setFont('helvetica', 'bold');
        doc.text(`Status: ${status}`, margin, yPosition);
        yPosition += 6;
        doc.setFont('helvetica', 'normal');
        doc.text(`Category: ${currentReportData.type.charAt(0).toUpperCase() + currentReportData.type.slice(1)}`, margin, yPosition);
        yPosition += 6;
        doc.text(`Impact: ${getImpactDescription(currentReportData.type, status)}`, margin, yPosition);
        yPosition += 15;

        // Threat Intelligence Sources Section
        doc.setFontSize(14);
        doc.setFont('helvetica', 'bold');
        doc.text('Threat Intelligence Sources', margin, yPosition);
        yPosition += 10;

        // Add source analysis based on type
        yPosition = addSourceAnalysisToPDF(doc, currentReportData, yPosition, margin, contentWidth);

        // Recommendations Section
        if (yPosition > 220) {
            doc.addPage();
            yPosition = 20;
        }

        doc.setFontSize(14);
        doc.setFont('helvetica', 'bold');
        doc.text('Recommendations', margin, yPosition);
        yPosition += 10;

        doc.setFontSize(11);
        doc.setFont('helvetica', 'normal');

        const recommendations = getRecommendations(currentReportData.type, status);
        recommendations.forEach(rec => {
            if (yPosition > 270) {
                doc.addPage();
                yPosition = 20;
            }
            doc.text(`• ${rec}`, margin, yPosition);
            yPosition += 6;
        });

        yPosition += 10;

        // Footer
        const footerY = doc.internal.pageSize.height - 25;
        doc.setFontSize(10);
        doc.setFont('helvetica', 'italic');
        doc.text('This report is generated by Hitachi Systems Threat Intelligence Platform', margin, footerY - 8);
        doc.text(`Report ID: TI-${Date.now()}`, margin, footerY);

        // Save the PDF
        const fileName = `threat_intelligence_${currentReportData.type}_${currentReportData.indicator}_${new Date().toISOString().split('T')[0]}.pdf`;
        doc.save(fileName);

    } catch (error) {
        console.error('PDF generation error:', error);
        showError('Failed to generate PDF report: ' + error.message);
    }
}

function addSourceAnalysisToPDF(doc, data, yPos, margin, contentWidth) {
    let yPosition = yPos;

    doc.setFontSize(12);
    doc.setFont('helvetica', 'bold');

    // AlienVault OTX
    doc.text('AlienVault OTX:', margin, yPosition);
    yPosition += 6;
    doc.setFontSize(11);
    doc.setFont('helvetica', 'normal');

    if (data.otx && !data.otx.error) {
        if (data.otx.pulses > 0) {
            doc.text(`Found ${data.otx.pulses} threat intelligence pulses`, margin, yPosition);
            yPosition += 6;
            if (data.otx.reputation !== undefined) {
                doc.text(`Reputation score: ${data.otx.reputation}`, margin, yPosition);
                yPosition += 6;
            }
        } else {
            doc.text('No threat intelligence found in AlienVault OTX', margin, yPosition);
            yPosition += 6;
        }
    } else {
        doc.text(`${data.type.charAt(0).toUpperCase() + data.type.slice(1)} analysis not supported by AlienVault OTX API`, margin, yPosition);
        yPosition += 6;
    }

    yPosition += 5;

    // VirusTotal
    doc.setFontSize(12);
    doc.setFont('helvetica', 'bold');
    doc.text('VirusTotal:', margin, yPosition);
    yPosition += 6;
    doc.setFontSize(11);
    doc.setFont('helvetica', 'normal');

    if (data.virustotal && !data.virustotal.error) {
        const total_engines = data.virustotal.malicious_count + (data.virustotal.vendors ? data.virustotal.vendors.length : 0) + 20; // Approximation

        if (data.type === 'hash' && data.virustotal.file_type) {
            doc.text(`VirusTotal: ${data.virustotal.malicious_count}/${total_engines} engines detected as malicious. File: ${data.indicator}.${data.virustotal.file_type.toLowerCase()}`, margin, yPosition);
            yPosition += 6;
            if (data.virustotal.file_size) {
                doc.text(`(${data.virustotal.file_type}, ${data.virustotal.file_size} bytes)`, margin, yPosition);
                yPosition += 6;
            }
        } else {
            doc.text(`VirusTotal: ${data.virustotal.malicious_count} security vendors flagged this ${data.type} as malicious`, margin, yPosition);
            yPosition += 6;
        }

        if (data.virustotal.vendors && data.virustotal.vendors.length > 0) {
            yPosition += 3;
            doc.text('Detected by:', margin, yPosition);
            yPosition += 6;
            data.virustotal.vendors.slice(0, 5).forEach(vendor => { // Show first 5 vendors
                if (yPosition > 270) {
                    doc.addPage();
                    yPosition = 20;
                }
                doc.text(` - ${vendor.vendor}: ${vendor.result}`, margin + 5, yPosition);
                yPosition += 5;
            });
            if (data.virustotal.vendors.length > 5) {
                doc.text(` ... and ${data.virustotal.vendors.length - 5} more`, margin + 5, yPosition);
                yPosition += 5;
            }
        }
    } else {
        doc.text(`${data.type.charAt(0).toUpperCase() + data.type.slice(1)} analysis not found in VirusTotal`, margin, yPosition);
        yPosition += 6;
    }

    yPosition += 10;

    // Additional sources for IP
    if (data.type === 'ip') {
        // AbuseIPDB
        doc.setFontSize(12);
        doc.setFont('helvetica', 'bold');
        doc.text('AbuseIPDB:', margin, yPosition);
        yPosition += 6;
        doc.setFontSize(11);
        doc.setFont('helvetica', 'normal');

        if (data.abuseipdb && !data.abuseipdb.error) {
            doc.text(`Confidence score: ${data.abuseipdb.confidence_score}% (${data.abuseipdb.total_reports} reports)`, margin, yPosition);
            yPosition += 6;
            if (data.abuseipdb.is_tor) {
                doc.text('âš  Identified as Tor exit node', margin, yPosition);
                yPosition += 6;
            }
            if (data.abuseipdb.is_whitelisted) {
                doc.text('âœ“ Whitelisted IP address', margin, yPosition);
                yPosition += 6;
            }
        } else {
            doc.text('No abuse reports found in AbuseIPDB', margin, yPosition);
            yPosition += 6;
        }

        yPosition += 10;
    }

    return yPosition;
}

function getRecommendations(type, status) {
    const baseRecs = [
        'Investigate any recent access to this target',
        'Check for indicators of compromise on systems that may have accessed this target',
        'Report to relevant security teams',
        'Consider threat hunting for related infrastructure'
    ];

    if (status === 'MALICIOUS') {
        if (type === 'ip') {
            return [
                'Block this IP address immediately',
                ...baseRecs
            ];
        } else if (type === 'domain') {
            return [
                'Block this domain immediately',
                'Check DNS logs for any resolution attempts',
                ...baseRecs
            ];
        } else if (type === 'hash') {
            return [
                'Block this file hash immediately',
                'Remove any instances of this file from systems',
                'Run full system scans on affected machines',
                ...baseRecs
            ];
        }
    } else if (status === 'SUSPICIOUS') {
        return [
            `Monitor this ${type} closely`,
            'Implement additional logging and alerting',
            ...baseRecs.slice(0, -1), // Remove threat hunting for suspicious items
            'Schedule regular re-assessment'
        ];
    } else {
        return [
            `No immediate action required for this ${type}`,
            'Continue regular monitoring',
            'Document findings for future reference',
            'Re-assess if behavior changes'
        ];
    }
}

function renderReport(data) {
    const resultsContent = document.getElementById('resultsContent');
    resultsContent.innerHTML = '';
    document.getElementById('resultsSection').style.display = 'block';

    let cardHTML = '';
    const type = data.type;

    if (type === 'ip') {
        cardHTML = renderIpReport(data);
    } else if (type === 'domain') {
        cardHTML = renderDomainReport(data);
    } else if (type === 'hash') {
        cardHTML = renderHashReport(data);
    } else {
        showError("Invalid report type received from server.");
        return;
    }

    resultsContent.innerHTML = cardHTML;
}

function renderIpReport(data) {
    const vtVendors = Array.isArray(data.virustotal?.vendors)
        ? data.virustotal.vendors
        : [];

    const vtVendorsHtml = vtVendors.length > 0
        ? vtVendors.map(v => `<li><strong>${v.vendor}:</strong> ${v.result}</li>`).join('')
        : 'No malicious or suspicious vendors detected.';
    const geoData = data.geolocation;
    const abuseData = data.abuseipdb;
    const otxData = data.otx;

    const torStatus = abuseData.is_tor ? 'Yes' : 'No';
    const whitelistStatus = abuseData.is_whitelisted ? 'Yes' : 'No';

    // OTX Report Rendering with error check
    const otxHtml = otxData.error ?
        `<div class="error-message">${otxData.error}</div>` :
        `<div class="otx-info">
            <p><strong>Pulses:</strong> ${otxData.pulses !== undefined ? otxData.pulses : 'N/A'}</p>
            <p><strong>ASN:</strong> ${otxData.asn || 'N/A'}</p>
            <p><strong>City:</strong> ${otxData.city || 'N/A'}</p>
            <p><strong>Reputation:</strong> ${otxData.reputation !== undefined ? otxData.reputation : 'N/A'}</p>
         </div>`;

    return `
        <div class="report-card">
            <div class="card-header">
                <h3><i class="fas fa-globe"></i> IP Address Analysis: ${currentReportData.indicator}</h3>
            </div>
            <div class="card-body">
                <h4><i class="fas fa-map-marker-alt"></i> Geographic Information</h4>
                <p><strong>Country:</strong> ${geoData.country || 'N/A'} (${geoData.country_code || 'N/A'})</p>
                <p><strong>Region:</strong> ${geoData.region || 'N/A'}</p>
                <p><strong>City:</strong> ${geoData.city || 'N/A'}</p>
                <p><strong>Postal Code:</strong> ${geoData.zip || 'N/A'}</p>
                <p><strong>Latitude/Longitude:</strong> ${geoData.lat !== undefined ? `${geoData.lat}, ${geoData.lon}` : 'N/A'}</p>
                <p><strong>Timezone:</strong> ${geoData.timezone || 'N/A'}</p>
                <p><strong>ISP:</strong> ${geoData.isp || 'N/A'}</p>
                <p><strong>Organization:</strong> ${geoData.org || 'N/A'}</p>
                <p><strong>AS Information:</strong> ${geoData.as_info || 'N/A'}</p>

                <h4><i class="fas fa-exclamation-triangle"></i> AbuseIPDB Report</h4>
                <p><strong>Confidence Score:</strong> ${abuseData.confidence_score !== undefined ? abuseData.confidence_score + '%' : 'N/A'}</p>
                <p><strong>Total Reports:</strong> ${abuseData.total_reports !== undefined ? abuseData.total_reports : 'N/A'}</p>
                <p><strong>Last Reported:</strong> ${abuseData.last_reported || 'N/A'}</p>
                <p><strong>IP Version:</strong> ${abuseData.ip_version || 'N/A'}</p>
                <p><strong>Is Public:</strong> ${abuseData.is_public ? 'Yes' : 'No'}</p>
                <p><strong>Is Tor Exit Node:</strong> ${torStatus}</p>
                <p><strong>Is Whitelisted:</strong> ${whitelistStatus}</p>
                <p><strong>ISP:</strong> ${abuseData.isp || 'N/A'}</p>
                <p><strong>Domain:</strong> ${abuseData.domain || 'N/A'}</p>
                <p><strong>Usage Type:</strong> ${abuseData.usage_type || 'N/A'}</p>
                <p><strong>Number of Distinct Users:</strong> ${abuseData.num_distinct_users !== undefined ? abuseData.num_distinct_users : 'N/A'}</p>
                <p><strong>Hostnames:</strong> ${abuseData.hostnames && abuseData.hostnames.length > 0 ? abuseData.hostnames.join(', ') : 'N/A'}</p>

                <h4><i class="fas fa-shield-virus"></i> VirusTotal Analysis</h4>
                <p><strong>Malicious Detections:</strong> ${data.virustotal.malicious_count}</p>
                <p><strong>ASN Owner:</strong> ${data.virustotal.as_owner || 'N/A'}</p>
                <p><strong>Country:</strong> ${data.virustotal.country || 'N/A'}</p>
                <ul>${vtVendorsHtml}</ul>

                <h4><i class="fas fa-search"></i> AlienVault OTX</h4>
                ${otxHtml}
            </div>
        </div>
    `;
}

function renderDomainReport(data) {
    const vtVendorsHtml = data.virustotal.vendors.length > 0 ?
        data.virustotal.vendors.map(v => `<li><strong>${v.vendor}:</strong> ${v.result}</li>`).join('') :
        'No malicious or suspicious vendors detected.';

    const otxData = data.otx;
    const otxHtml = otxData.error ?
        `<div class="error-message">${otxData.error}</div>` :
        `<div class="otx-info">
            <p><strong>Pulses:</strong> ${otxData.pulses !== undefined ? otxData.pulses : 'N/A'}</p>
            <p><strong>Reputation:</strong> ${otxData.reputation !== undefined ? otxData.reputation : 'N/A'}</p>
         </div>`;

    return `
        <div class="report-card">
            <div class="card-header">
                <h3><i class="fas fa-globe"></i> Domain Analysis: ${currentReportData.indicator}</h3>
            </div>
            <div class="card-body">
                <h4><i class="fas fa-shield-virus"></i> VirusTotal Analysis</h4>
                <p><strong>Malicious Detections:</strong> ${data.virustotal.malicious_count}</p>
                <p><strong>Whois:</strong></p>
                <pre>${data.virustotal.whois || 'N/A'}</pre>
                <ul>${vtVendorsHtml}</ul>

                <h4><i class="fas fa-search"></i> AlienVault OTX</h4>
                ${otxHtml}
            </div>
        </div>
    `;
}

function renderHashReport(data) {
    const vtVendorsHtml = data.virustotal.vendors.length > 0 ?
        data.virustotal.vendors.map(v => `<li><strong>${v.vendor}:</strong> ${v.result}</li>`).join('') :
        'No malicious or suspicious vendors detected.';

    const otxData = data.otx;
    const otxHtml = otxData.error ?
        `<div class="error-message">${otxData.error}</div>` :
        `<div class="otx-info">
            <p><strong>Pulses:</strong> ${otxData.pulses !== undefined ? otxData.pulses : 'N/A'}</p>
            <p><strong>Reputation:</strong> ${otxData.reputation !== undefined ? otxData.reputation : 'N/A'}</p>
         </div>`;

    return `
        <div class="report-card">
            <div class="card-header">
                <h3><i class="fas fa-file"></i> File Hash Analysis: ${currentReportData.indicator}</h3>
            </div>
            <div class="card-body">
                <h4><i class="fas fa-shield-virus"></i> VirusTotal Analysis</h4>
                <p><strong>Malicious Detections:</strong> ${data.virustotal.malicious_count}</p>
                <p><strong>File Type:</strong> ${data.virustotal.file_type || 'N/A'}</p>
                <p><strong>File Size:</strong> ${data.virustotal.file_size !== undefined ? `${data.virustotal.file_size} bytes` : 'N/A'}</p>
                <ul>${vtVendorsHtml}</ul>

                <h4><i class="fas fa-search"></i> AlienVault OTX</h4>
                ${otxHtml}
            </div>
        </div>
    `;
}

// Updated loadStatistics function to show only total analyses
async function loadStatistics() {
    try {
        const response = await fetch('/stats');
        const stats = await response.json();

        const statsText = document.getElementById('statsText');
        statsText.textContent = `Total Analyses: ${stats.total_analyses || 0}`;
    } catch (error) {
        console.error('Failed to load statistics:', error);
        document.getElementById('statsText').textContent = 'Failed to load statistics';
    }
}

function clearResults() {
    document.getElementById('resultsSection').style.display = 'none';
    currentReportData = null;
}

function showLoading(message) {
    document.getElementById('loadingText').textContent = message;
    document.getElementById('loadingOverlay').style.display = 'flex';
}

function hideLoading() {
    document.getElementById('loadingOverlay').style.display = 'none';
}

function showError(message) {
    document.getElementById('errorMessage').textContent = message;
    document.getElementById('errorModal').style.display = 'flex';
}

function hideError() {
    document.getElementById('errorModal').style.display = 'none';
}