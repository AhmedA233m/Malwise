import './ErrorBanner.css';

export default function ErrorBanner({ error, onDismiss, onRetry }) {
  if (!error) return null;

  return (
    <div className="error-banner">
      <div className="error-content">
        <div className="error-icon">⚠</div>
        <div className="error-message">
          <p className="error-title">Error</p>
          <p className="error-text">{error}</p>
        </div>
      </div>
      <div className="error-actions">
        {onRetry && (
          <button className="error-btn retry-btn" onClick={onRetry}>
            Retry
          </button>
        )}
        <button className="error-btn dismiss-btn" onClick={onDismiss}>
          Dismiss
        </button>
      </div>
    </div>
  );
}
