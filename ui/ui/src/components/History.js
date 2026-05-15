import React, { useState, useEffect } from "react";
import axios from "axios";
import {
  Clock,
  File,
  Check,
  CheckSquare,
  XSquare,
  Download,
  Trash2,
  RefreshCw,
  AlertCircle,
} from "lucide-react";

const { malwiseApi } = window;

const DEFAULT_API_BASE_URL = "http://localhost:8000";

export function History({ colors, history, deleteHistoryItems, clearHistory }) {
  const [apiBaseUrl, setApiBaseUrl] = useState(DEFAULT_API_BASE_URL);
  const [histories, setHistories] = useState([]);
  const [selectedItems, setSelectedItems] = useState([]);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState(null);
  const [refreshKey, setRefreshKey] = useState(0);

  useEffect(() => {
    const fetchHistories = async () => {
      setIsLoading(true);
      setError(null);

      try {
        const url = malwiseApi?.getApiBaseUrl
          ? await malwiseApi.getApiBaseUrl()
          : DEFAULT_API_BASE_URL;

        setApiBaseUrl(url);
        console.log("History using API:", url);

        const response = await axios.get(`${url}/list-all`, {
          timeout: 30000,
        });

        const analyses = response.data.analyses || [];

        const transformedHistories = analyses.map((analysis) => ({
          id: analysis.id,
          fileName: analysis.file_name || "Unknown",
          fileSize: analysis.file_size
            ? `${(analysis.file_size / (1024 * 1024)).toFixed(2)} MB`
            : "N/A",
          date: analysis.analysis_timestamp
            ? new Date(analysis.analysis_timestamp).toLocaleString()
            : analysis.created_at
            ? new Date(analysis.created_at).toLocaleString()
            : "N/A",
          status:
            analysis.status === "completed"
              ? analysis.prediction === "benign"
                ? "benign"
                : "malicious"
              : analysis.status || "unknown",
          stage: analysis.stage || "N/A",
          message: analysis.message || "",
          confidence: analysis.confidence
            ? Math.round(analysis.confidence * 100)
            : 0,
          riskLevel: analysis.risk_level || "Unknown",
        }));

        setHistories(transformedHistories);
      } catch (err) {
        console.error("Error fetching history:", err);

        if (history && history.length > 0) {
          setHistories(history);
        } else {
          setError(
            `Failed to fetch analysis history. Check backend: ${apiBaseUrl}/health`
          );
        }
      } finally {
        setIsLoading(false);
      }
    };

    fetchHistories();
  }, [refreshKey, history]);

  const toggleSelection = (id) => {
    setSelectedItems((prev) =>
      prev.includes(id) ? prev.filter((i) => i !== id) : [...prev, id]
    );
  };

  const selectAll = () => {
    if (selectedItems.length === histories.length) {
      setSelectedItems([]);
    } else {
      setSelectedItems(histories.map((h) => h.id));
    }
  };

  const exportSelected = async () => {
    const selectedResults = histories.filter((h) => selectedItems.includes(h.id));
    const jsonData = JSON.stringify(selectedResults, null, 2);

    if (malwiseApi) {
      const filePath = await malwiseApi.saveFileDialog(
        `malwise_history_export_${Date.now()}.json`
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
      const blob = new Blob([jsonData], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");

      a.href = url;
      a.download = `malwise_history_export_${Date.now()}.json`;
      a.click();

      URL.revokeObjectURL(url);
    }
  };

  const deleteSelected = async () => {
    if (selectedItems.length === 0) return;

    try {
      const response = await axios.post(
        `${apiBaseUrl}/delete-batch`,
        {
          analysis_ids: selectedItems,
        },
        {
          timeout: 30000,
        }
      );

      if (response.status === 200) {
        setHistories(histories.filter((h) => !selectedItems.includes(h.id)));
        setSelectedItems([]);

        if (deleteHistoryItems) {
          deleteHistoryItems(selectedItems);
        }
      }
    } catch (err) {
      console.error("Error deleting items:", err);
      alert("Failed to delete selected items. Please try again.");
    }
  };

  const handleClearAll = async () => {
    if (histories.length === 0) return;

    const allIds = histories.map((h) => h.id);

    try {
      const response = await axios.post(
        `${apiBaseUrl}/delete-batch`,
        {
          analysis_ids: allIds,
        },
        {
          timeout: 30000,
        }
      );

      if (response.status === 200) {
        setHistories([]);
        setSelectedItems([]);

        if (clearHistory) {
          clearHistory();
        }
      }
    } catch (err) {
      console.error("Error clearing history:", err);
      alert("Failed to clear history. Please try again.");
    }
  };

  const handleRefresh = () => {
    setRefreshKey((prev) => prev + 1);
  };

  return (
    <div className="space-y-6">
      <div className={`flex items-center justify-between border-b ${colors.border} pb-4`}>
        <div>
          <h1 className="text-xl font-bold tracking-wider">SCAN HISTORY</h1>
          <p className={`text-sm ${colors.textMuted}`}>
            Record of all analyzed files
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={handleRefresh}
            disabled={isLoading}
            className={`flex items-center gap-2 px-4 py-2 text-sm border ${colors.activeBorder} ${colors.buttonHover} transition-colors ${
              isLoading ? "opacity-50 cursor-not-allowed" : ""
            }`}
            title="Refresh history"
          >
            <RefreshCw className={`w-4 h-4 ${isLoading ? "animate-spin" : ""}`} />
            REFRESH
          </button>

          {selectedItems.length > 0 && (
            <>
              <button
                onClick={exportSelected}
                className={`flex items-center gap-2 px-4 py-2 text-sm border ${colors.activeBorder} ${colors.buttonHover} transition-colors`}
              >
                <Download className="w-4 h-4" />
                EXPORT ({selectedItems.length})
              </button>

              <button
                onClick={deleteSelected}
                className="flex items-center gap-2 px-4 py-2 text-sm border border-red-500/50 text-red-400 hover:bg-red-500/10 transition-colors"
              >
                <Trash2 className="w-4 h-4" />
                DELETE ({selectedItems.length})
              </button>
            </>
          )}
        </div>
      </div>

      {error && (
        <div className="border border-yellow-500/50 bg-yellow-500/10 p-4 flex items-center gap-4">
          <AlertCircle className="w-6 h-6 text-yellow-500 flex-shrink-0" />
          <div>
            <p className="text-sm font-bold text-yellow-500">Warning</p>
            <p className={`text-sm ${colors.textMuted}`}>{error}</p>
          </div>
        </div>
      )}

      {!error && (
        <div className="border border-blue-500/50 bg-blue-500/10 p-4 flex items-center gap-4">
          <AlertCircle className="w-6 h-6 text-blue-500 flex-shrink-0" />
          <div>
            <p className="text-sm font-bold text-blue-500">
              Session-Only Storage
            </p>
            <p className={`text-sm ${colors.textMuted}`}>
              Results are stored in memory only. They will be cleared when the
              backend server stops. Export results to save them permanently.
            </p>
          </div>
        </div>
      )}

      {isLoading && (
        <div className={`border ${colors.border} p-8 text-center`}>
          <RefreshCw
            className={`w-8 h-8 mx-auto mb-4 ${colors.textMuted} animate-spin`}
          />
          <p className={colors.textMuted}>Loading scan history...</p>
        </div>
      )}

      {!isLoading && histories.length > 0 ? (
        <div className={`border ${colors.border}`}>
          <div
            className={`grid grid-cols-6 gap-4 p-3 ${colors.active} border-b ${colors.border} text-xs ${colors.textMuted}`}
          >
            <span className="flex items-center gap-2">
              <button
                onClick={selectAll}
                className={`w-4 h-4 border ${colors.border} flex items-center justify-center ${
                  selectedItems.length === histories.length && histories.length > 0
                    ? colors.active
                    : ""
                }`}
              >
                {selectedItems.length === histories.length &&
                  histories.length > 0 && <Check className="w-3 h-3" />}
              </button>
              SELECT
            </span>
            <span>FILENAME</span>
            <span>SIZE</span>
            <span>DATE</span>
            <span>STATUS</span>
            <span>CONFIDENCE</span>
          </div>

          {histories.map((item) => (
            <div
              key={item.id}
              className={`grid grid-cols-6 gap-4 p-3 border-b ${colors.border} text-sm ${colors.hover}`}
            >
              <span className="flex items-center">
                <button
                  onClick={() => toggleSelection(item.id)}
                  className={`w-4 h-4 border ${colors.border} flex items-center justify-center ${
                    selectedItems.includes(item.id) ? colors.active : ""
                  }`}
                >
                  {selectedItems.includes(item.id) && <Check className="w-3 h-3" />}
                </button>
              </span>

              <span className="flex items-center gap-2">
                <File className={`w-4 h-4 ${colors.textMuted}`} />
                {item.fileName}
              </span>

              <span className={colors.textMuted}>{item.fileSize}</span>
              <span className={colors.textMuted}>{item.date}</span>

              <span className="flex items-center gap-2">
                {item.status === "benign" ? (
                  <>
                    <CheckSquare className="w-4 h-4 text-green-500" />
                    <span className="text-green-500">BENIGN</span>
                  </>
                ) : item.status === "malicious" ? (
                  <>
                    <XSquare className="w-4 h-4 text-red-500" />
                    <span className="text-red-500">MALICIOUS</span>
                  </>
                ) : item.status === "failed" ? (
                  <>
                    <AlertCircle className="w-4 h-4 text-red-500" />
                    <span className="text-red-500">FAILED</span>
                  </>
                ) : (
                  <>
                    <RefreshCw className="w-4 h-4 text-yellow-500 animate-spin" />
                    <span className="text-yellow-500">
                      {String(item.status).toUpperCase()}
                    </span>
                  </>
                )}
              </span>

              <span>
                {item.status === "benign" || item.status === "malicious"
                  ? `${item.confidence}%`
                  : "Pending"}
              </span>
            </div>
          ))}
        </div>
      ) : (
        !isLoading && (
          <div className={`border ${colors.border} p-12 text-center`}>
            <Clock className={`w-12 h-12 mx-auto mb-4 ${colors.textMuted}`} />
            <p className={colors.textMuted}>No scan history available</p>
          </div>
        )
      )}

      {!isLoading && histories.length > 0 && (
        <div className="flex justify-center pt-4">
          <button
            onClick={handleClearAll}
            className="px-6 py-2 text-sm border border-red-500/30 text-red-400 hover:bg-red-500/5 transition-colors"
          >
            CLEAR ALL HISTORY
          </button>
        </div>
      )}
    </div>
  );
}