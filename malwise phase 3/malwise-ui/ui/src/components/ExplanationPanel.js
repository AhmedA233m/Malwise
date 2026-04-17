export default function ExplanationPanel({ explanation }) {
  return (
    <div className="explain-panel">
      <h3>AI Explanation</h3>
      <p>{explanation || "No explanation yet."}</p>
    </div>
  );
}