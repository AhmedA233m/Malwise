import './ExplanationDetail.css';

/**
 * ExplanationDetail Component
 * Displays the unified explanation with top factors, risk assessment, and recommendations
 */
export default function ExplanationDetail({ explanation }) {
  if (!explanation) return null;

  const summary = explanation.summary || 'No explanation available';
  const topFactors = explanation.top_factors || [];
  const recommendations = explanation.recommendations || [];
  const riskAssessment = explanation.risk_assessment || {};
  const confidence = Math.round((explanation.confidence || 0) * 100);

  return (
    <div className="explanation-detail">
      <h3 className="explanation-title">AI Explanation</h3>

      {/* Summary */}
      <div className="explanation-summary">
        <p>{summary}</p>
      </div>

      {/* Top Factors */}
      {topFactors.length > 0 && (
        <div className="factors-section">
          <h4 className="section-title">Top Contributing Factors</h4>
          <div className="factors-list">
            {topFactors.slice(0, 5).map((factor, idx) => {
              const value = typeof factor.value === 'number' ? factor.value : parseFloat(factor.value);
              const impact = typeof factor.impact === 'number' ? factor.impact : parseFloat(factor.impact);
              const isMalicious = value > 0;

              return (
                <div key={idx} className="factor-item">
                  <div className="factor-header">
                    <span className="factor-name">{factor.name || `Factor ${idx + 1}`}</span>
                    <span className={`factor-impact ${isMalicious ? 'malicious' : 'benign'}`}>
                      {isMalicious ? '↑' : '↓'} {Math.abs(impact).toFixed(3)}
                    </span>
                  </div>
                  <div className="factor-bar">
                    <div
                      className={`factor-fill ${isMalicious ? 'malicious' : 'benign'}`}
                      style={{ width: `${Math.min(Math.abs(impact) * 100, 100)}%` }}
                    ></div>
                  </div>
                  <div className="factor-value">Value: {value.toFixed(4)}</div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Risk Assessment */}
      {Object.keys(riskAssessment).length > 0 && (
        <div className="risk-section">
          <h4 className="section-title">Risk Assessment</h4>
          <div className="risk-grid">
            {Object.entries(riskAssessment).map(([key, value]) => (
              <div key={key} className="risk-item">
                <div className="risk-label">{key.replace(/_/g, ' ').toUpperCase()}</div>
                <div className="risk-value">{typeof value === 'number' ? value.toFixed(2) : value}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Recommendations */}
      {recommendations.length > 0 && (
        <div className="recommendations-section">
          <h4 className="section-title">Recommendations</h4>
          <div className="recommendations-list">
            {recommendations.map((rec, idx) => (
              <div key={idx} className="recommendation-item">
                <div className="rec-icon">→</div>
                <p>{rec}</p>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
