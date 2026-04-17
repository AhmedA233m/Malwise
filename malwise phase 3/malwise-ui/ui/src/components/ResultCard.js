export default function ResultCard({ result }) {
  if (!result) return null;

  return (
    <div className="result-card">
      <h2>{result.label}</h2>
      <p>Confidence: {result.confidence}%</p>
      <p>Risk Score: {result.risk}</p>
    </div>
  );
}