import React from 'react';
import { Minus, Square, X } from 'lucide-react';

const { ipcRenderer } = window.require ? window.require('electron') : { ipcRenderer: null };

export function TitleBar({ colors }) {
  const handleMinimize = () => {
    ipcRenderer?.send('minimize-window');
  };

  const handleMaximize = () => {
    ipcRenderer?.send('maximize-window');
  };

  const handleClose = () => {
    ipcRenderer?.send('close-window');
  };

  return (
    <div className={`h-8 ${colors.bgSecondary} border-b ${colors.border} flex items-center justify-between px-2 titlebar-drag`}>
      <div className="flex items-center gap-2 text-xs">
        <span className={colors.textMuted}>MALWISE v1.0.0</span>
      </div>
      
      <div className="flex items-center titlebar-no-drag">
        <button
          onClick={handleMinimize}
          className={`p-2 ${colors.hover} transition-colors`}
        >
          <Minus className="w-3 h-3" />
        </button>
        <button
          onClick={handleMaximize}
          className={`p-2 ${colors.hover} transition-colors`}
        >
          <Square className="w-3 h-3" />
        </button>
        <button
          onClick={handleClose}
          className="p-2 hover:bg-red-500 hover:text-white transition-colors"
        >
          <X className="w-3 h-3" />
        </button>
      </div>
    </div>
  );
}
