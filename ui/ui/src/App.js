import React, { useState, useRef } from 'react';
import { TitleBar } from './components/TitleBar';
import { Sidebar } from './components/Sidebar';
import { Scanner } from './components/Scanner';
import { History } from './components/History';
import { Settings } from './components/Settings';

function App() {
  const [activeTab, setActiveTab] = useState('scanner');
  const [theme, setTheme] = useState('dark');
  const [history, setHistory] = useState([
    {
      id: '1',
      fileName: 'setup_v2.exe',
      fileSize: '45.2 MB',
      date: '2024-01-15 14:32',
      status: 'benign',
      confidence: 98.5,
      explanation: 'The executable shows standard installation patterns with valid digital signatures from a trusted publisher. No suspicious API calls, registry modifications, or network behaviors detected.'
    },
    {
      id: '2',
      fileName: 'crack_tool.exe',
      fileSize: '892 KB',
      date: '2024-01-14 09:45',
      status: 'malicious',
      confidence: 94.2,
      explanation: 'High-risk indicators detected: attempts to modify system files, contains obfuscated code sections, and attempts to disable Windows Defender. Behavior consistent with Trojan.GenericKD family.'
    },
    {
      id: '3',
      fileName: 'updater.exe',
      fileSize: '12.4 MB',
      date: '2024-01-13 16:55',
      status: 'benign',
      confidence: 99.1,
      explanation: 'Legitimate software updater with verified certificate chain. Standard update mechanisms detected with no anomalous behaviors.'
    },
  ]);
  const [historyPaused, setHistoryPaused] = useState(false);

  const addToHistory = (result) => {
    if (!historyPaused) {
      setHistory(prev => [result, ...prev]);
    }
  };

  const clearHistory = () => {
    setHistory([]);
  };

  const deleteHistoryItems = (ids) => {
    setHistory(prev => prev.filter(h => !ids.includes(h.id)));
  };

  // Theme colors
  const colors = theme === 'dark' ? {
    bg: 'bg-neutral-950',
    bgSecondary: 'bg-neutral-900/50',
    bgTertiary: 'bg-black',
    text: 'text-neutral-100',
    textMuted: 'text-neutral-500',
    textMuted2: 'text-neutral-600',
    border: 'border-neutral-800',
    borderLight: 'border-neutral-700',
    hover: 'hover:bg-white/5',
    active: 'bg-white/5',
    activeText: 'text-white',
    activeBorder: 'border-white',
    buttonHover: 'hover:bg-white hover:text-black',
    progressBg: 'bg-neutral-900',
    progressFill: 'bg-white',
  } : {
    bg: 'bg-white',
    bgSecondary: 'bg-neutral-100/50',
    bgTertiary: 'bg-neutral-50',
    text: 'text-neutral-900',
    textMuted: 'text-neutral-500',
    textMuted2: 'text-neutral-400',
    border: 'border-neutral-200',
    borderLight: 'border-neutral-300',
    hover: 'hover:bg-black/5',
    active: 'bg-black/5',
    activeText: 'text-black',
    activeBorder: 'border-black',
    buttonHover: 'hover:bg-black hover:text-white',
    progressBg: 'bg-neutral-200',
    progressFill: 'bg-black',
  };

  return (
    <div className={`min-h-screen ${colors.bg} ${colors.text} font-mono ${theme === 'light' ? 'light-mode' : ''}`}>
      {/* Scanline Effect */}
      <div className="scanline" />
      
      {/* Vignette Effect */}
      <div className="vignette" />

      {/* Title Bar */}
      <TitleBar colors={colors} />

      <div className="flex h-[calc(100vh-32px)]">
        {/* Sidebar */}
        <Sidebar 
          activeTab={activeTab} 
          setActiveTab={setActiveTab} 
          colors={colors} 
        />

        {/* Main Content */}
        <main className="flex-1 p-6 overflow-y-auto">
          {activeTab === 'scanner' && (
            <Scanner 
              colors={colors} 
              addToHistory={addToHistory} 
            />
          )}

          {activeTab === 'history' && (
            <History 
              colors={colors} 
              history={history}
              deleteHistoryItems={deleteHistoryItems}
              clearHistory={clearHistory}
            />
          )}

          {activeTab === 'settings' && (
            <Settings 
              colors={colors}
              theme={theme}
              setTheme={setTheme}
              historyPaused={historyPaused}
              setHistoryPaused={setHistoryPaused}
              clearHistory={clearHistory}
            />
          )}
        </main>
      </div>
    </div>
  );
}

export default App;
