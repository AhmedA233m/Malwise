import { useState, useContext, useEffect } from "react";
import { AppContext } from "../context/AppContext";
import FilePicker from "../components/FilePicker";
import RadarIcon from "../components/RadarIcon";
import ResetIcon from "../components/ResetIcon";
import LoadingSpinner from "../components/LoadingSpinner";
import ErrorBanner from "../components/ErrorBanner";
import AnalysisResult from "../components/AnalysisResult";
import ExplanationDetail from "../components/ExplanationDetail";
import { analyzeFile, pollUntilComplete } from "../services/api";

export default function Dashboard() {
  const { addToHistory, setError, error, clearError, setIsLoading, isLoading } = useContext(AppContext);

  const [file, setFile] = useState(null);
  const [elapsed, setElapsed] = useState(0);
  const [scanning, setScanning] = useState(false);
  const [result, setResult] = useState(null);
  const [explanation, setExplanation] = useState(null);

  // Timer for elapsed time
  useEffect(() => {
    let interval;
    if (scanning) {
      interval = setInterval(() => {
        setElapsed(prev => prev + 100);
      }, 100);
    }
    return () => clearInterval(interval);
  }, [scanning]);

  const validateFile = (selectedFile) => {
    if (!selectedFile) {
      setError("No file selected");
      return false;
    }

    // if (!selectedFile.name.toLowerCase().endsWith('.exe')) {
    //   setError("Only .exe files are supported");
    //   return false;
    // }

    const maxSize = 500 * 1024 * 1024; // 500 MB
    if (selectedFile.size > maxSize) {
      setError("File size exceeds 500 MB limit");
      return false;
    }

    return true;
  };

  const handleRetry = () => {
    clearError();
    startScan();
  };

  const startScan = async () => {
    if (!file || !validateFile(file)) return;

    clearError();
    setScanning(true);
    setElapsed(0);
    setResult(null);
    setExplanation(null);
    setIsLoading(true);

    try {
      // Submit file to API
      console.log('Submitting file for analysis:', file.name);
      const analysisId = await analyzeFile(file);
      console.log('Analysis ID:', analysisId);

      // Poll for completion with progress tracking
      const fullResult = await pollUntilComplete(analysisId, 300000, (progress) => {
        console.log('Poll update:', progress);
        setElapsed(progress.elapsed);
      });

      console.log('Analysis complete:', fullResult);

      // Extract result and explanation
      const detectionResult = {
        ...fullResult,
        fileName: file.name,
        timestamp: new Date().toLocaleString(),
      };

      setResult(fullResult);

      // Extract explanation from unified_explanation or create from available data
      const explanation = fullResult.unified_explanation || {
        prediction: fullResult.detection_result?.final_prediction || 'unknown',
        confidence: fullResult.detection_result?.confidence || 0,
        summary: fullResult.detection_result?.analysis_summary || 'Analysis complete',
        top_factors: fullResult.detection_result?.top_features || [],
        risk_assessment: fullResult.detection_result?.risk_assessment || {},
        recommendations: fullResult.detection_result?.recommendations || [],
      };

      setExplanation(explanation);

      // Add to history
      addToHistory({
        ...detectionResult,
        prediction: fullResult.detection_result?.final_prediction || 'unknown',
        confidence: Math.round((fullResult.detection_result?.confidence || 0) * 100),
        risk: fullResult.detection_result?.risk_level || 'unknown',
        date: new Date().toLocaleString(),
        analysisId: analysisId,
      });

    } catch (err) {
      console.error('Analysis failed:', err);
      setError(err.message || 'Analysis failed. Please try again.');
    } finally {
      setScanning(false);
      setIsLoading(false);
    }
  };

  const handleNewScan = () => {
    setFile(null);
    setResult(null);
    setExplanation(null);
    setElapsed(0);
    clearError();
  };

  return (
    <div className="page max-w-5xl mx-auto">
      <h1 className="text-4xl font-bold mb-3">Scan File</h1>

      {error && (
        <ErrorBanner
          error={error}
          onDismiss={clearError}
          onRetry={result ? null : handleRetry}
        />
      )}

      {!scanning && !result && (
        <>
          <FilePicker file={file} setFile={setFile} />

          {file && (
            <div className="scan-controls">
              <button
                className="scan-btn"
                onClick={startScan}
              >
                <RadarIcon />
                <span>Scan</span>
              </button>
            </div>
          )}
        </>
      )}

      {scanning && (
        <LoadingSpinner status={scanning ? 'processing' : 'completed'} elapsed={elapsed} />
      )}

      {result && !scanning && (
        <>
          <AnalysisResult result={result} fileName={file?.name} />
          <ExplanationDetail explanation={explanation} />

          <button
            className="new-scan-btn"
            onClick={handleNewScan}
          >
            <ResetIcon />
            <span>New Scan</span>
          </button>
        </>
      )}
    </div>
  );
}