import React, { useState, useRef, useEffect } from "react";
import axios from "axios";
import {
  FolderSearch,
  File,
  Terminal,
  Wifi,
  CheckSquare,
  XSquare,
  Brain,
  Gauge,
  Download,
  AlertCircle,
} from "lucide-react";

const { malwiseApi } = window;

const DEFAULT_API_BASE_URL = "https://api.malwise.org";

export function Scanner({ colors, addToHistory }) {
  const [apiBaseUrl, setApiBaseUrl] = useState(DEFAULT_API_BASE_URL);
  const [selectedFile, setSelectedFile] = useState(null);
  const [isScanning, setIsScanning] = useState(false);
  const [scanResult, setScanResult] = useState(null);
  const [scanError, setScanError] = useState(null);
  const [progress, setProgress] = useState(0);
  const [apiOnline, setApiOnline] = useState(false);
  const fileInputRef = useRef(null);

  useEffect(() => {
    const initApi = async () => {
      try {
        const url = malwiseApi?.getApiBaseUrl
          ? await malwiseApi.getApiBaseUrl()
          : DEFAULT_API_BASE_URL;

        setApiBaseUrl(url);
        console.log("Using API:", url);

        const response = await axios.get(`${url}/health`, {
          timeout: 10000,
        });

        console.log("API Health:", response.data);
        setApiOnline(true);
      } catch (error) {
        console.warn("API server not available:", error.message);
        setApiOnline(false);
      }
    };

    initApi();
  }, []);

  const handleFileSelect = (e) => {
    const file = e.target.files?.[0];

    if (file) {
      setSelectedFile(file);
      setScanResult(null);
      setScanError(null);
      setProgress(0);
    }
  };

  const handleBrowseClick = async () => {
    if (malwiseApi) {
      const filePath = await malwiseApi.openFileDialog();

      if (filePath) {
        const fileName = malwiseApi.basename(filePath);

        setSelectedFile({
          name: fileName,
          path: filePath,
          size: null,
        });

        setScanResult(null);
        setScanError(null);
        setProgress(0);
      }
    } else {
      fileInputRef.current?.click();
    }
  };

  const buildFormData = () => {
    const formData = new FormData();

    if (selectedFile.path && malwiseApi) {
      const fileContent = malwiseApi.readFileSync(selectedFile.path);
      const blob = new Blob([fileContent], {
        type: "application/octet-stream",
      });

      formData.append("file", blob, selectedFile.name || "sample.exe");
      return formData;
    }

    if (selectedFile && selectedFile.size !== undefined) {
      formData.append("file", selectedFile);
      return formData;
    }

    throw new Error("No valid file selected for scanning");
  };

  const executeScan = async () => {
    if (!selectedFile) return;

    setIsScanning(true);
    setScanResult(null);
    setScanError(null);
    setProgress(10);

    try {
      const formData = buildFormData();

      // STEP 1: Upload file → get analysis_id
      const uploadResponse = await axios.post(
        `${apiBaseUrl}/analyze`,
        formData
      );

      const analysisId = uploadResponse.data.analysis_id;

      if (!analysisId) {
        throw new Error("Backend did not return analysis ID");
      }

      console.log("Analysis started:", analysisId);

      setProgress(20);

      // STEP 2: Poll status
      let status = "queued";
      let attempts = 0;

      const pollInterval = 3000; // 3 seconds
      const maxAttempts = 200; // ~10 minutes

      while (attempts < maxAttempts) {
        const statusResponse = await axios.get(
          `${apiBaseUrl}/status/${analysisId}`
        );

        const statusData = statusResponse.data;

        status = statusData.status;

        console.log("Status:", statusData);

        // Update progress dynamically
        if (statusData.progress) {
          setProgress(statusData.progress);
        }

        if (status === "completed") {
          break;
        }

        if (status === "failed") {
          throw new Error(statusData.error || "Analysis failed");
        }

        // Wait before next poll
        await new Promise((resolve) => setTimeout(resolve, pollInterval));
        attempts++;
      }

      if (status !== "completed") {
        throw new Error("Analysis timeout");
      }

      setProgress(90);

      // STEP 3: Get final result
      const resultResponse = await axios.get(
        `${apiBaseUrl}/result/${analysisId}`
      );

      const result = resultResponse.data;

      const detectionResult = result.detection_result || {};
      const explanation = result.unified_explanation || {};

      const finalPrediction =
        detectionResult.final_prediction ||
        explanation.prediction ||
        "unknown";

      const formattedResult = {
        id: analysisId,
        fileName:
          selectedFile.name || detectionResult.file_name || "Unknown file",
        filePath: selectedFile.path || "N/A",
        fileSize: detectionResult.file_size
          ? `${(detectionResult.file_size / (1024 * 1024)).toFixed(2)} MB`
          : selectedFile.size
          ? `${(selectedFile.size / (1024 * 1024)).toFixed(2)} MB`
          : "Unknown",
        date: new Date(
          detectionResult.analysis_timestamp || Date.now()
        ).toLocaleString(),
        status: finalPrediction === "benign" ? "benign" : "malicious",
        confidence: Math.round((detectionResult.confidence || 0) * 100),
        explanation:
          explanation.summary ||
          "Analysis complete. No additional details available.",
        riskLevel: detectionResult.risk_level || "Unknown",
        decisionSource: detectionResult.decision_source || "Unknown",
        topFactors: explanation.top_factors || [],
        recommendations: explanation.recommendations || [],
        fullResult: result,
        // Evasion warning — does NOT change verdict, flags sandbox evasion behavior
        evasionWarning: explanation.evasion_warning || false,
        evasionWarningMsg: explanation.evasion_warning_msg || null,
      };

      setProgress(100);
      setScanResult(formattedResult);

      if (addToHistory) {
        addToHistory(formattedResult);
      }
    } catch (error) {
      console.error("Scan error:", error);

      let errorMessage = "Unknown error occurred";

      if (error.response?.data?.detail) {
        errorMessage = error.response.data.detail;
      } else if (error.message?.includes("timeout")) {
        errorMessage = "Analysis took too long (CAPE delay)";
      } else if (error.message) {
        errorMessage = error.message;
      }

      setScanError(errorMessage);
      setProgress(0);
    } finally {
      setIsScanning(false);
    }
  };

  const exportResult = async (result) => {
    const exportData = {
      analysis_id: result.id,
      file_name: result.fileName,
      file_size: result.fileSize,
      scan_date: result.date,
      verdict: result.status,
      confidence: result.confidence,
      risk_level: result.riskLevel,
      decision_source: result.decisionSource,
      explanation: result.explanation,
      top_factors: result.topFactors,
      recommendations: result.recommendations,
      full_result: result.fullResult,
    };

    const jsonData = JSON.stringify(exportData, null, 2);

    if (malwiseApi) {
      const filePath = await malwiseApi.saveFileDialog(
        `malwise_scan_${result.fileName}_${Date.now()}.json`
      );

      if (filePath) {
        try {
          malwiseApi.writeFileSync(filePath, jsonData);
        } catch (error) {
          console.error("Error saving file:", error);
          alert("Failed to save file");
        }
      }
    } else {
      const blob = new Blob([jsonData], {
        type: "application/json",
      });

      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");

      a.href = url;
      a.download = `malwise_scan_${result.fileName}_${Date.now()}.json`;
      a.click();

      URL.revokeObjectURL(url);
    }
  };

  const resetScanner = () => {
    setSelectedFile(null);
    setScanResult(null);
    setScanError(null);
    setProgress(0);
  };

  return (
    <div className="space-y-6">
      <div className={`flex items-center justify-between border-b ${colors.border} pb-4`}>
        <div>
          <h1 className="text-xl font-bold tracking-wider">FILE SCANNER</h1>
          <p className={`text-sm ${colors.textMuted}`}>
            Advanced threat detection system
          </p>
        </div>

        <div className={`flex items-center gap-2 text-xs ${colors.textMuted}`}>
          <Wifi className="w-4 h-4" />
          <span>{apiOnline ? "Backend connected" : "Backend offline"}</span>
        </div>
      </div>

      <input
        ref={fileInputRef}
        type="file"
        accept=".exe"
        onChange={handleFileSelect}
        className="hidden"
      />

      {!isScanning && !scanResult && (
        <div className={`border ${colors.border} p-6`}>
          <div className={`text-xs ${colors.textMuted} tracking-wider mb-4`}>
            // SELECT TARGET FILE
          </div>

          <div
            onClick={handleBrowseClick}
            className={`border border-dashed ${colors.borderLight} p-12 text-center cursor-pointer ${colors.hover} transition-all`}
          >
            <FolderSearch className={`w-12 h-12 mx-auto mb-4 ${colors.textMuted}`} />
            <p className="text-lg mb-2">Click to browse files</p>
            <p className={`text-sm ${colors.textMuted2}`}>
              Only .exe files are supported
            </p>
          </div>

          {selectedFile && (
            <div className={`mt-4 flex items-center justify-between p-4 ${colors.active} border ${colors.border}`}>
              <div className="flex items-center gap-3">
                <File className="w-5 h-5" />

                <div>
                  <p className="font-bold">{selectedFile.name}</p>
                  <p className={`text-sm ${colors.textMuted}`}>
                    {selectedFile.size
                      ? `${(selectedFile.size / (1024 * 1024)).toFixed(2)} MB | Executable`
                      : "Executable file"}
                  </p>
                </div>
              </div>

              <button
                onClick={executeScan}
                className={`px-6 py-2 text-sm border ${colors.activeBorder} ${colors.buttonHover} transition-colors font-bold`}
              >
                EXECUTE SCAN
              </button>
            </div>
          )}
        </div>
      )}

      {isScanning && (
        <div className={`border ${colors.border} p-8`}>
          <div className="flex flex-col items-center justify-center py-12">
            <div className="relative w-24 h-24 mb-6">
              <div className={`absolute inset-0 border-4 ${colors.border} rounded-full`} />
              <div className="absolute inset-0 border-4 border-transparent border-t-current rounded-full animate-spin" />
              <Terminal className="absolute inset-0 m-auto w-8 h-8" />
            </div>

            <h2 className="text-xl font-bold tracking-wider mb-2">
              ANALYZING FILE
            </h2>

            <p className={`text-sm ${colors.textMuted} mb-6`}>
              {selectedFile?.name}
            </p>

            <div className="w-full max-w-md space-y-2">
              <div className={`h-2 ${colors.progressBg} border ${colors.border} overflow-hidden`}>
                <div
                  className={`h-full ${colors.progressFill}`}
                  style={{ width: `${progress}%` }}
                />
              </div>

              <div className={`flex justify-between text-xs ${colors.textMuted}`}>
                <span>Running deep analysis...</span>
                <span>{progress}%</span>
              </div>
            </div>
          </div>
        </div>
      )}

      {scanError && (
        <div className="border border-red-500/50 bg-red-500/10 p-6 mb-4">
          <div className="flex items-center gap-4">
            <AlertCircle className="w-8 h-8 text-red-500 flex-shrink-0" />
            <div>
              <h3 className="font-bold text-red-500 mb-1">Analysis Error</h3>
              <p className={`text-sm ${colors.textMuted}`}>{scanError}</p>
            </div>
          </div>

          <button
            onClick={resetScanner}
            className="mt-4 px-4 py-2 text-sm border border-red-500/50 text-red-400 hover:bg-red-500/10 transition-colors"
          >
            Try Another File
          </button>
        </div>
      )}

      {scanResult && !isScanning && (
        <div className="space-y-4">
          <div className="grid grid-cols-3 gap-4">
            <div className={`border ${colors.border} p-6`}>
              <div className={`text-xs ${colors.textMuted} tracking-wider mb-4`}>
                // VERDICT
              </div>

              <div className="flex items-center gap-4">
                {scanResult.status === "benign" ? (
                  <CheckSquare className="w-12 h-12 text-green-500" />
                ) : (
                  <XSquare className="w-12 h-12 text-red-500" />
                )}

                <div>
                  <p
                    className={`text-2xl font-bold ${
                      scanResult.status === "benign"
                        ? "text-green-500"
                        : "text-red-500"
                    }`}
                  >
                    {scanResult.status.toUpperCase()}
                  </p>

                  <p className={`text-sm ${colors.textMuted}`}>
                    {scanResult.fileName}
                  </p>
                </div>
              </div>
            </div>

            <div className={`border ${colors.border} p-6`}>
              <div className={`text-xs ${colors.textMuted} tracking-wider mb-4`}>
                // CONFIDENCE SCORE
              </div>

              <div className="flex items-center gap-4">
                <Gauge className="w-12 h-12" />
                <div>
                  <p className="text-3xl font-bold">
                    {scanResult.confidence}%
                  </p>
                  <p className={`text-sm ${colors.textMuted}`}>
                    Analysis certainty
                  </p>
                </div>
              </div>
            </div>

            <div className={`border ${colors.border} p-6`}>
              <div className={`text-xs ${colors.textMuted} tracking-wider mb-4`}>
                // RISK LEVEL
              </div>

              <div>
                <p
                  className={`text-2xl font-bold ${
                    scanResult.riskLevel === "high"
                      ? "text-red-500"
                      : scanResult.riskLevel === "medium"
                      ? "text-yellow-500"
                      : "text-green-500"
                  }`}
                >
                  {String(scanResult.riskLevel).toUpperCase()}
                </p>

                <p className={`text-sm ${colors.textMuted}`}>
                  Threat assessment
                </p>
              </div>
            </div>
          </div>

          {scanResult.evasionWarning && (
            <div className="border border-yellow-500/60 bg-yellow-500/10 p-4 flex items-start gap-4">
              <AlertCircle className="w-5 h-5 text-yellow-500 flex-shrink-0 mt-0.5" />
              <div>
                <p className="text-sm font-bold text-yellow-400 mb-1">
                  ⚠️ SANDBOX EVASION DETECTED
                </p>
                <p className="text-sm text-yellow-200/80">
                  {scanResult.evasionWarningMsg}
                </p>
              </div>
            </div>
          )}

          <div className={`border ${colors.border} p-6 grid grid-cols-2 gap-4`}>
            <div>
              <div className={`text-xs ${colors.textMuted} tracking-wider mb-2`}>
                DECISION SOURCE
              </div>
              <p className="text-sm font-mono">{scanResult.decisionSource}</p>
            </div>

            <div>
              <div className={`text-xs ${colors.textMuted} tracking-wider mb-2`}>
                ANALYSIS ID
              </div>
              <p className="text-sm font-mono">{scanResult.id}</p>
            </div>

            <div>
              <div className={`text-xs ${colors.textMuted} tracking-wider mb-2`}>
                FILE SIZE
              </div>
              <p className="text-sm font-mono">{scanResult.fileSize}</p>
            </div>

            <div>
              <div className={`text-xs ${colors.textMuted} tracking-wider mb-2`}>
                SCAN DATE
              </div>
              <p className="text-sm font-mono">{scanResult.date}</p>
            </div>
          </div>

          <div className={`border ${colors.border} p-6`}>
            <div className={`text-xs ${colors.textMuted} tracking-wider mb-4 flex items-center gap-2`}>
              <Brain className="w-4 h-4" />
              // AI ANALYSIS EXPLANATION
            </div>

            <p className={`leading-relaxed ${colors.textMuted}`}>
              {scanResult.explanation}
            </p>
          </div>

          {scanResult.topFactors && scanResult.topFactors.length > 0 && (
            <div className={`border ${colors.border} p-6`}>
              <div className={`text-xs ${colors.textMuted} tracking-wider mb-4`}>
                // TOP CONTRIBUTING FACTORS
              </div>

              <div className="space-y-3">
                {scanResult.topFactors.slice(0, 5).map((factor, idx) => (
                  <div
                    key={idx}
                    className={`border-l-4 pl-3 py-1 ${
                      scanResult.status === "benign"
                        ? "border-green-500"
                        : "border-red-500"
                    }`}
                  >
                    <p className="text-sm font-mono">
                      <span className="font-bold">
                        {factor.name || factor.feature}
                      </span>
                    </p>

                    {factor.reason && (
                      <p className={`text-xs ${colors.textMuted}`}>
                        {factor.reason}
                      </p>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {scanResult.recommendations && scanResult.recommendations.length > 0 && (
            <div className={`border ${colors.border} p-6`}>
              <div className={`text-xs ${colors.textMuted} tracking-wider mb-4`}>
                // RECOMMENDATIONS
              </div>

              <ul className="space-y-2">
                {scanResult.recommendations.map((rec, idx) => (
                  <li key={idx} className="text-sm flex gap-2">
                    <span className="text-yellow-500">→</span>
                    <span>{rec}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          <div className={`border ${colors.border} p-6 flex items-center gap-4`}>
            <button
              onClick={() => exportResult(scanResult)}
              className={`flex items-center justify-center gap-2 px-6 py-3 border ${colors.activeBorder} ${colors.buttonHover} transition-colors font-bold flex-1`}
            >
              <Download className="w-4 h-4" />
              EXPORT RESULT
            </button>

            <button
              onClick={resetScanner}
              className={`flex-1 py-3 border ${colors.border} ${colors.hover} transition-colors text-sm font-bold`}
            >
              SCAN ANOTHER FILE
            </button>
          </div>
        </div>
      )}
    </div>
  );
}