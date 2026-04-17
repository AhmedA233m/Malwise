import { createContext, useState, useEffect } from "react";

export const AppContext = createContext();

export function AppProvider({ children }) {
  const [darkMode, setDarkMode] = useState(true);
  const [history, setHistory] = useState([]);
  const [pauseHistory, setPauseHistory] = useState(false);

  // Analysis state
  const [currentAnalysis, setCurrentAnalysis] = useState(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState(null);
  const [apiUrl, setApiUrl] = useState(process.env.REACT_APP_API_URL || 'http://localhost:8000');

  // Load history from localStorage on mount
  useEffect(() => {
    const savedHistory = localStorage.getItem('malwise_history');
    if (savedHistory) {
      try {
        setHistory(JSON.parse(savedHistory));
      } catch (e) {
        console.error('Failed to load history:', e);
      }
    }

    const savedApiUrl = localStorage.getItem('malwise_api_url');
    if (savedApiUrl) {
      setApiUrl(savedApiUrl);
    }
  }, []);

  // Save history to localStorage whenever it changes
  useEffect(() => {
    localStorage.setItem('malwise_history', JSON.stringify(history));
  }, [history]);

  // Save API URL to localStorage whenever it changes
  useEffect(() => {
    localStorage.setItem('malwise_api_url', apiUrl);
  }, [apiUrl]);

  const addToHistory = (report) => {
    if (!pauseHistory) {
      setHistory(prev => [report, ...prev]);
      // Also set as current analysis
      setCurrentAnalysis(report);
    }
  };

  const clearHistory = () => setHistory([]);

  const clearError = () => setError(null);

  const updateApiUrl = (newUrl) => setApiUrl(newUrl);

  return (
    <AppContext.Provider value={{
      darkMode, setDarkMode,
      history, addToHistory, clearHistory,
      pauseHistory, setPauseHistory,
      currentAnalysis, setCurrentAnalysis,
      isLoading, setIsLoading,
      error, setError, clearError,
      apiUrl, updateApiUrl
    }}>
      {children}
    </AppContext.Provider>
  );
}