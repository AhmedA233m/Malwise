import axios from 'axios';

// Get API URL from environment or default to localhost:8000
const API_BASE_URL = process.env.REACT_APP_API_URL || 'http://localhost:8000';

const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: 300000, // 5 minute timeout for long analyses
});

/**
 * Submit a file for analysis
 * @param {File} file - The .exe file to analyze
 * @returns {Promise<string>} - analysis_id
 */
export const analyzeFile = async (file) => {
  try {
    const formData = new FormData();
    formData.append('file', file);

    const response = await api.post('/analyze', formData, {
      headers: {
        'Content-Type': 'multipart/form-data',
      },
    });

    if (!response.data.analysis_id) {
      throw new Error('No analysis_id in response');
    }

    return response.data.analysis_id;
  } catch (error) {
    throw new Error(`Failed to submit file: ${error.message}`);
  }
};

/**
 * Check the status of an analysis
 * @param {string} analysisId - The analysis ID
 * @returns {Promise<Object>} - {status, file_name, file_size}
 */
export const checkAnalysisStatus = async (analysisId) => {
  try {
    const response = await api.get(`/status/${analysisId}`);
    return response.data;
  } catch (error) {
    if (error.response?.status === 404) {
      throw new Error('Analysis not found');
    }
    throw new Error(`Failed to check status: ${error.message}`);
  }
};

/**
 * Get the full analysis result with explanations
 * @param {string} analysisId - The analysis ID
 * @returns {Promise<Object>} - Full analysis result with detection and explanation
 */
export const getAnalysisResult = async (analysisId) => {
  try {
    const response = await api.get(`/result/${analysisId}`);
    return response.data;
  } catch (error) {
    if (error.response?.status === 404) {
      throw new Error('Analysis result not found');
    }
    throw new Error(`Failed to get result: ${error.message}`);
  }
};

/**
 * Get just the explanation for an analysis
 * @param {string} analysisId - The analysis ID
 * @returns {Promise<Object>} - Explanation data
 */
export const getExplanation = async (analysisId) => {
  try {
    const response = await api.get(`/explain/${analysisId}`);
    return response.data;
  } catch (error) {
    if (error.response?.status === 404) {
      throw new Error('Explanation not found');
    }
    throw new Error(`Failed to get explanation: ${error.message}`);
  }
};

/**
 * Poll for analysis completion
 * @param {string} analysisId - The analysis ID
 * @param {number} maxWaitTime - Max wait time in milliseconds (default: 300s)
 * @param {Function} onProgress - Callback for progress updates
 * @returns {Promise<Object>} - Final analysis result
 */
export const pollUntilComplete = async (analysisId, maxWaitTime = 300000, onProgress = null) => {
  const pollInterval = 2000; // Poll every 2 seconds
  const startTime = Date.now();

  return new Promise((resolve, reject) => {
    const poll = async () => {
      try {
        const elapsed = Date.now() - startTime;

        if (elapsed > maxWaitTime) {
          reject(new Error(`Analysis timeout after ${maxWaitTime / 1000}s`));
          return;
        }

        const statusData = await checkAnalysisStatus(analysisId);

        if (onProgress) {
          onProgress({
            status: statusData.status,
            elapsed,
            maxWaitTime,
          });
        }

        if (statusData.status === 'completed') {
          // Analysis complete, get full result
          const result = await getAnalysisResult(analysisId);
          resolve(result);
        } else if (statusData.status === 'failed') {
          reject(new Error('Analysis failed on backend'));
        } else {
          // Still processing, poll again
          setTimeout(poll, pollInterval);
        }
      } catch (error) {
        reject(error);
      }
    };

    poll();
  });
};

/**
 * Get API configuration info
 * @returns {Object} - {baseURL, timeout}
 */
export const getApiConfig = () => ({
  baseURL: API_BASE_URL,
  timeout: 300000,
});

export default api;
