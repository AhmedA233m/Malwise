import React, { useState, useRef, useEffect } from 'react';
import axios from 'axios';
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
  AlertCircle
} from 'lucide-react';

// Access Electron APIs through preload bridge
const { malwiseApi } = window;

// API Configuration
const API_BASE_URL = 'http://192.168.0.111:8000';
const API_CLIENT = axios.create({
  baseURL: API_BASE_URL,
  timeout: 600000, // 10 minutes timeout for long analysis
});

export function Scanner({ colors, addToHistory }) {
  const [selectedFile, setSelectedFile] = useState(null);
  const [isScanning, setIsScanning] = useState(false);
  const [scanResult, setScanResult] = useState(null);
  const [scanError, setScanError] = useState(null);
  const [progress, setProgress] = useState(0);
  const fileInputRef = useRef(null);

  // Check API health on mount
  useEffect(() => {
    const checkAPIHealth = async () => {
      try {
        const response = await axios.get(`${API_BASE_URL}/health`, { timeout: 5000 });
        console.log('API Health:', response.data);
      } catch (error) {
        console.warn('API server not available:', error.message);
      }
    };
    
    checkAPIHealth();
  }, []);

  const handleFileSelect = (e) => {
    const file = e.target.files?.[0];
    if (file) {
      setSelectedFile(file);
      setScanResult(null);
      setScanError(null);
    }
  };

  const handleBrowseClick = async () => {
    // Use Electron's native file dialog for better .exe filtering
    if (malwiseApi) {
      const filePath = await malwiseApi.openFileDialog();
      if (filePath) {
        const fileName = malwiseApi.basename(filePath);
        setSelectedFile({
          name: fileName,
          path: filePath
        });
        setScanResult(null);
        setScanError(null);
      }
    } else {
      // Fallback for web preview
      fileInputRef.current?.click();
    }
  };

  const executeScan = async () => {
    if (!selectedFile) return;
    
    setIsScanning(true);
    setScanResult(null);
    setScanError(null);
    setProgress(10);
    
    try {
      // Prepare form data
      const formData = new FormData();
      
      if (selectedFile.path && malwiseApi) {
        // Electron: File selected from dialog
        try {
          const fileContent = malwiseApi.readFileSync(selectedFile.path);
          const blob = new Blob([fileContent], { type: 'application/octet-stream' });
          formData.append('file', blob, selectedFile.name);
        } catch (error) {
          throw new Error(`Failed to read file: ${error.message}`);
        }
      } else if (selectedFile && selectedFile.size !== undefined) {
        // Web: File object from input element
        formData.append('file', selectedFile);
      } else {
        throw new Error('No valid file to scan');
      }
      
      // Upload file for analysis
      setProgress(20);
      console.log('Starting analysis for:', selectedFile.name);
      
      const uploadResponse = await API_CLIENT.post('/analyze', formData, {
        headers: {
          'Content-Type': 'multipart/form-data',
        },
      });
      
      setProgress(50);
      const analysisId = uploadResponse.data.analysis_id;
      console.log('Analysis started with ID:', analysisId);
      
      // Fetch the detailed result
      setProgress(70);
      const resultResponse = await axios.get(`${API_BASE_URL}/result/${analysisId}`, {
        timeout: 30000
      });
      
      setProgress(90);
      const result = resultResponse.data;
      const detectionResult = result.detection_result || {};
      const explanation = result.unified_explanation || {};
      
      // Format result for display
      const formattedResult = {
        id: analysisId,
        fileName: selectedFile.name || detectionResult.file_name,
        filePath: selectedFile.path || 'N/A',
        fileSize: detectionResult.file_size 
          ? `${(detectionResult.file_size / (1024 * 1024)).toFixed(2)} MB`
          : 'Unknown',
        date: new Date(detectionResult.analysis_timestamp || Date.now()).toLocaleString(),
        status: detectionResult.final_prediction === 'benign' ? 'benign' : 'malicious',
        confidence: Math.round((detectionResult.confidence || 0) * 100),
        explanation: explanation.summary || 'Analysis complete. No additional details available.',
        riskLevel: detectionResult.risk_level || 'Unknown',
        decisionSource: detectionResult.decision_source || 'Unknown',
        topFactors: explanation.top_factors || [],
        recommendations: explanation.recommendations || [],
        fullResult: result // Store full result for export
      };
      
      setProgress(100);
      setScanResult(formattedResult);
      setIsScanning(false);
      addToHistory(formattedResult);
      
    } catch (error) {
      console.error('Full scan error:', {
        message: error.message,
        code: error.code,
        status: error.response?.status,
        statusText: error.response?.statusText,
        data: error.response?.data,
        fullError: error
      });
      setIsScanning(false);
      
      let errorMessage = 'Unknown error occurred during analysis';
      
      if (error.code === 'ECONNREFUSED' || error.message?.includes('ECONNREFUSED')) {
        errorMessage = 'Cannot connect to API server (localhost:8000). Is the backend running? Check if start.bat or start.ps1 completed successfully.';
      } else if (error.message?.includes('Network Error') || error.message?.includes('ERR_')) {
        errorMessage = `Network connectivity issue: ${error.message}. Make sure the API server is running.`;
      } else if (error.response?.status === 404) {
        errorMessage = 'Analysis result not found. The backend may not have completed processing.';
      } else if (error.message?.includes('timeout')) {
        errorMessage = 'Analysis timed out. The file may be too large or the system too busy.';
      } else if (error.response?.data?.detail) {
        errorMessage = error.response.data.detail;
      } else if (error.message) {
        errorMessage = error.message;
      }
      
      setScanError(errorMessage);
      setProgress(0);
    }
  };

  const exportResult = async (result) => {
    // Export full result data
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
      full_result: result.fullResult // Include backend data
    };
    
    const jsonData = JSON.stringify(exportData, null, 2);
    
    if (malwiseApi) {
      // Use Electron's save dialog
      const filePath = await malwiseApi.saveFileDialog(`malwise_scan_${result.fileName}_${Date.now()}.json`);
      if (filePath) {
        try {
          malwiseApi.writeFileSync(filePath, jsonData);
        } catch (error) {
          console.error('Error saving file:', error);
          alert('Failed to save file');
        }
      }
    } else {
      // Fallback for web preview
      const blob = new Blob([jsonData], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `malwise_scan_${result.fileName}_${Date.now()}.json`;
      a.click();
      URL.revokeObjectURL(url);
    }
  };

  const resetScanner = () => {
    setSelectedFile(null);
    setScanResult(null);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className={`flex items-center justify-between border-b ${colors.border} pb-4`}>
        <div>
          <h1 className="text-xl font-bold tracking-wider">FILE SCANNER</h1>
          <p className={`text-sm ${colors.textMuted}`}>Advanced threat detection system</p>
        </div>
        <div className={`flex items-center gap-2 text-xs ${colors.textMuted}`}>
          <Wifi className="w-4 h-4" />
          <span>Connected to threat database</span>
        </div>
      </div>

      {/* Hidden file input - only accepts .exe */}
      <input
        ref={fileInputRef}
        type="file"
        accept=".exe"
        onChange={handleFileSelect}
        className="hidden"
      />

      {/* Pre-scan state: File Selection */}
      {!isScanning && !scanResult && (
        <div className={`border ${colors.border} p-6`}>
          <div className={`text-xs ${colors.textMuted} tracking-wider mb-4`}>// SELECT TARGET FILE</div>
          
          <div 
            onClick={handleBrowseClick}
            className={`border border-dashed ${colors.borderLight} p-12 text-center cursor-pointer ${colors.hover} transition-all`}
          >
            <FolderSearch className={`w-12 h-12 mx-auto mb-4 ${colors.textMuted}`} />
            <p className="text-lg mb-2">Click to browse files</p>
            <p className={`text-sm ${colors.textMuted2}`}>Only .exe files are supported</p>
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
                      : 'Executable file'}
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

      {/* Scanning state: Loading */}
      {isScanning && (
        <div className={`border ${colors.border} p-8`}>
          <div className="flex flex-col items-center justify-center py-12">
            <div className="relative w-24 h-24 mb-6">
              <div className={`absolute inset-0 border-4 ${colors.border} rounded-full`} />
              <div className={`absolute inset-0 border-4 border-transparent border-t-current rounded-full animate-spin`} />
              <Terminal className="absolute inset-0 m-auto w-8 h-8" />
            </div>
            <h2 className="text-xl font-bold tracking-wider mb-2">ANALYZING FILE</h2>
            <p className={`text-sm ${colors.textMuted} mb-6`}>{selectedFile?.name}</p>
            
            <div className="w-full max-w-md space-y-2">
              <div className={`h-2 ${colors.progressBg} border ${colors.border} overflow-hidden`}>
                <div className={`h-full ${colors.progressFill}`} style={{ width: `${progress}%` }} />
              </div>
              <div className={`flex justify-between text-xs ${colors.textMuted}`}>
                <span>Running deep analysis...</span>
                <span>{progress}%</span>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Error state */}
      {scanError && (
        <div className={`border border-red-500/50 bg-red-500/10 p-6 mb-4`}>
          <div className="flex items-center gap-4">
            <AlertCircle className="w-8 h-8 text-red-500 flex-shrink-0" />
            <div>
              <h3 className="font-bold text-red-500 mb-1">Analysis Error</h3>
              <p className={`text-sm ${colors.textMuted}`}>{scanError}</p>
            </div>
          </div>
          <button
            onClick={() => {
              setSelectedFile(null);
              setScanError(null);
              setProgress(0);
            }}
            className={`mt-4 px-4 py-2 text-sm border border-red-500/50 text-red-400 hover:bg-red-500/10 transition-colors`}
          >
            Try Another File
          </button>
        </div>
      )}

      {/* Post-scan state: Results */}
      {scanResult && !isScanning && (
        <div className="space-y-4">
          {/* Result Grid */}
          <div className="grid grid-cols-3 gap-4">
            {/* Status */}
            <div className={`border ${colors.border} p-6`}>
              <div className={`text-xs ${colors.textMuted} tracking-wider mb-4`}>// VERDICT</div>
              <div className="flex items-center gap-4">
                {scanResult.status === 'benign' ? (
                  <CheckSquare className="w-12 h-12 text-green-500" />
                ) : (
                  <XSquare className="w-12 h-12 text-red-500" />
                )}
                <div>
                  <p className={`text-2xl font-bold ${scanResult.status === 'benign' ? 'text-green-500' : 'text-red-500'}`}>
                    {scanResult.status.toUpperCase()}
                  </p>
                  <p className={`text-sm ${colors.textMuted}`}>{scanResult.fileName}</p>
                </div>
              </div>
            </div>

            {/* Confidence */}
            <div className={`border ${colors.border} p-6`}>
              <div className={`text-xs ${colors.textMuted} tracking-wider mb-4`}>// CONFIDENCE SCORE</div>
              <div className="flex items-center gap-4">
                <Gauge className="w-12 h-12" />
                <div>
                  <p className="text-3xl font-bold">{scanResult.confidence}%</p>
                  <p className={`text-sm ${colors.textMuted}`}>Analysis certainty</p>
                </div>
              </div>
            </div>

            {/* Risk Level */}
            <div className={`border ${colors.border} p-6`}>
              <div className={`text-xs ${colors.textMuted} tracking-wider mb-4`}>// RISK LEVEL</div>
              <div>
                <p className={`text-2xl font-bold ${scanResult.riskLevel === 'high' ? 'text-red-500' : scanResult.riskLevel === 'medium' ? 'text-yellow-500' : 'text-green-500'}`}>
                  {scanResult.riskLevel.toUpperCase()}
                </p>
                <p className={`text-sm ${colors.textMuted}`}>Threat assessment</p>
              </div>
            </div>
          </div>

          {/* Additional Details */}
          <div className={`border ${colors.border} p-6 grid grid-cols-2 gap-4`}>
            <div>
              <div className={`text-xs ${colors.textMuted} tracking-wider mb-2`}>DECISION SOURCE</div>
              <p className={`text-sm font-mono`}>{scanResult.decisionSource}</p>
            </div>
            <div>
              <div className={`text-xs ${colors.textMuted} tracking-wider mb-2`}>ANALYSIS ID</div>
              <p className={`text-sm font-mono`}>{scanResult.id}</p>
            </div>
            <div>
              <div className={`text-xs ${colors.textMuted} tracking-wider mb-2`}>FILE SIZE</div>
              <p className={`text-sm font-mono`}>{scanResult.fileSize}</p>
            </div>
            <div>
              <div className={`text-xs ${colors.textMuted} tracking-wider mb-2`}>SCAN DATE</div>
              <p className={`text-sm font-mono`}>{scanResult.date}</p>
            </div>
          </div>

          {/* AI Explanation */}
          <div className={`border ${colors.border} p-6`}>
            <div className={`text-xs ${colors.textMuted} tracking-wider mb-4 flex items-center gap-2`}>
              <Brain className="w-4 h-4" />
              // AI ANALYSIS EXPLANATION
            </div>
            <p className={`leading-relaxed ${colors.textMuted}`}>
              {scanResult.explanation}
            </p>
          </div>

          {/* Top Factors */}
          {scanResult.topFactors && scanResult.topFactors.length > 0 && (
            <div className={`border ${colors.border} p-6`}>
              <div className={`text-xs ${colors.textMuted} tracking-wider mb-4`}>// TOP CONTRIBUTING FACTORS</div>
              <div className="space-y-3">
                {scanResult.topFactors.slice(0, 5).map((factor, idx) => (
                  <div key={idx} className={`border-l-4 pl-3 py-1 ${scanResult.status === 'benign' ? 'border-green-500' : 'border-red-500'}`}>
                    <p className="text-sm font-mono"><span className="font-bold">{factor.name || factor.feature}</span></p>
                    {factor.reason && <p className={`text-xs ${colors.textMuted}`}>{factor.reason}</p>}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Recommendations */}
          {scanResult.recommendations && scanResult.recommendations.length > 0 && (
            <div className={`border ${colors.border} p-6`}>
              <div className={`text-xs ${colors.textMuted} tracking-wider mb-4`}>// RECOMMENDATIONS</div>
              <ul className="space-y-2">
                {scanResult.recommendations.map((rec, idx) => (
                  <li key={idx} className={`text-sm flex gap-2`}>
                    <span className="text-yellow-500">→</span>
                    <span>{rec}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Export */}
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
