export default function Speedometer({ progress }) {
  return (
    <div className="speedometer">
      <div
        className="speed-fill"
        style={{ width: `${progress}%` }}
      />
      <p>{progress}%</p>
    </div>
  );
}