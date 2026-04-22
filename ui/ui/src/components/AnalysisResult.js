import './AnalysisResult.css';

/**
 * AnalysisResult Component
 * Displays the malware detection result with prediction, confidence, and file info
 */
export default function AnalysisResult({ result, fileName }) {
  if (!result) return null;

  const detection = result.detection_result || {};
  const prediction = detection.final_prediction || 'unknown';
  const confidence = Math.round((detection.confidence || 0) * 100);
  const staticConf = Math.round((detection.static_confidence || 0) * 100);
  const dynamicConf = Math.round((detection.dynamic_confidence || 0) * 100);

  const isMalware = prediction.toLowerCase() === 'malware';
  const riskLevel = detection.risk_level || 'unknown';

  const getRiskColor = (level) => {
    const l = level.toLowerCase();
    if (l === 'high') return 'high';
    if (l === 'medium') return 'medium';
    return 'low';
  };

  return (
    <div className={`analysis-result ${isMalware ? 'malware' : 'benign'}`}>
      <div className="result-header">
        <div className="result-icon">{isMalware ? '⚠' : '✓'}</div>
        <div className="result-title">
          <h2>{isMalware ? 'Malware Detected' : 'File is Benign'}</h2>
          <p className="result-subtitle">{fileName}</p>
        </div>
      </div>

      <div className="result-grid">
        {/* Prediction Card */}
        <div className="result-card">
          <div className="card-label">Prediction</div>
          <div className={`card-value prediction ${prediction.toLowerCase()}`}>
            {prediction.toUpperCase()}
          </div>
        </div>

        {/* Overall Confidence */}
        <div className="result-card">
          <div className="card-label">Overall Confidence</div>
          <div className="card-value">{confidence}%</div>
          <div className="confidence-bar">
            <div className="confidence-fill" style={{ width: `${confidence}%` }}></div>
          </div>
        </div>

        {/* Static Analysis */}
        <div className="result-card">
          <div className="card-label">Static Analysis</div>
          <div className="card-value">{staticConf}%</div>
        </div>

        {/* Dynamic Analysis */}
        <div className="result-card">
          <div className="card-label">Dynamic Analysis</div>
          <div className="card-value">{dynamicConf}%</div>
        </div>

        {/* Risk Level */}
        <div className={`result-card risk ${getRiskColor(riskLevel)}`}>
          <div className="card-label">Risk Level</div>
          <div className={`card-value risk-${getRiskColor(riskLevel)}`}>
            {riskLevel.toUpperCase()}
          </div>
        </div>
      </div>

      {/* File Details */}
      {detection.file_hash && (
        <div className="result-details">
          <div className="detail-row">
            <span className="detail-label">File Hash (MD5):</span>
            <span className="detail-value">{detection.file_hash.substring(0, 16)}...</span>
          </div>
          {detection.file_size && (
            <div className="detail-row">
              <span className="detail-label">File Size:</span>
              <span className="detail-value">{(detection.file_size / 1024).toFixed(2)} KB</span>
            </div>
          )}
          {detection.analysis_timestamp && (
            <div className="detail-row">
              <span className="detail-label">Analysis Time:</span>
              <span className="detail-value">{new Date(detection.analysis_timestamp).toLocaleString()}</span>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
