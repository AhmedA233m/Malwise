import './LoadingSpinner.css';

export default function LoadingSpinner({ status = 'processing', elapsed = 0 }) {
  const stages = [
    { name: 'Validating', icon: '✓' },
    { name: 'Static Analysis', icon: '📊' },
    { name: 'Dynamic Analysis', icon: '⚙' },
    { name: 'Done', icon: '✓' },
  ];

  const timeSeconds = Math.floor(elapsed / 1000);

  return (
    <div className="loading-spinner">
      <div className="spinner-content">
        <h3 className="spinner-title">Analyzing File</h3>

        <div className="stages-container">
          {stages.map((stage, idx) => (
            <div key={idx} className={`stage ${status === 'completed' ? 'completed' : idx === 0 ? 'active' : 'pending'}`}>
              <div className="stage-icon">{stage.icon}</div>
              <div className="stage-name">{stage.name}</div>
            </div>
          ))}
        </div>

        <div className="progress-bar">
          <div className="progress-fill"></div>
        </div>

        <div className="spinner-timer">
          <span>{timeSeconds}s elapsed</span>
        </div>
      </div>
    </div>
  );
}
