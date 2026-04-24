import React from 'react';
import { Moon, Sun } from 'lucide-react';

export function Settings({ colors, theme, setTheme, historyPaused, setHistoryPaused, clearHistory }) {
  return (
    <div className="space-y-6">
      <div className={`border-b ${colors.border} pb-4`}>
        <h1 className="text-xl font-bold tracking-wider">SYSTEM CONFIG</h1>
        <p className={`text-sm ${colors.textMuted}`}>Configure scanner preferences</p>
      </div>

      <div className="grid gap-6 max-w-2xl">
        {/* Theme */}
        <div className={`border ${colors.border} p-4`}>
          <div className={`text-xs ${colors.textMuted} tracking-wider mb-4`}>// TERMINAL MODE</div>
          <div className="flex gap-4">
            <button
              onClick={() => setTheme('dark')}
              className={`flex-1 flex items-center justify-center gap-3 p-4 border transition-colors ${
                theme === 'dark' 
                  ? `${colors.activeBorder} ${colors.active}` 
                  : `${colors.border} ${colors.hover}`
              }`}
            >
              <Moon className="w-5 h-5" />
              <span className="font-bold">DARK</span>
            </button>
            <button
              onClick={() => setTheme('light')}
              className={`flex-1 flex items-center justify-center gap-3 p-4 border transition-colors ${
                theme === 'light' 
                  ? `${colors.activeBorder} ${colors.active}` 
                  : `${colors.border} ${colors.hover}`
              }`}
            >
              <Sun className="w-5 h-5" />
              <span className="font-bold">LIGHT</span>
            </button>
          </div>
        </div>

        {/* History Settings */}
        <div className={`border ${colors.border} p-4 space-y-4`}>
          <div className={`text-xs ${colors.textMuted} tracking-wider`}>// HISTORY CONFIG</div>
          
          <div className={`flex items-center justify-between py-3 border-b ${colors.border}`}>
            <div>
              <p className="font-bold">PAUSE LOGGING</p>
              <p className={`text-sm ${colors.textMuted}`}>Suspend history recording</p>
            </div>
            <button 
              onClick={() => setHistoryPaused(!historyPaused)}
              className={`w-16 text-center py-1 text-sm border transition-colors ${
                historyPaused 
                  ? `${colors.activeBorder} ${colors.active}` 
                  : `${colors.border} ${colors.textMuted}`
              }`}
            >
              {historyPaused ? 'ON' : 'OFF'}
            </button>
          </div>

          <div className="flex items-center justify-between py-3">
            <div>
              <p className="font-bold">PURGE HISTORY</p>
              <p className={`text-sm ${colors.textMuted}`}>Delete all scan records</p>
            </div>
            <button 
              onClick={clearHistory}
              className="px-4 py-1 text-sm border border-red-500/50 text-red-400 hover:bg-red-500/10 transition-colors"
            >
              EXECUTE
            </button>
          </div>
        </div>

        {/* System Info */}
        <div className={`border ${colors.border} p-4`}>
          <div className={`text-xs ${colors.textMuted} tracking-wider mb-4`}>// SYSTEM INFO</div>
          <div className="space-y-2 text-sm">
            <div className="flex justify-between">
              <span className={colors.textMuted}>VERSION</span>
              <span>MALWISE v1.0.0</span>
            </div>
            <div className="flex justify-between">
              <span className={colors.textMuted}>MODEL</span>
              <span>AI Core 2024.01</span>
            </div>
            <div className="flex justify-between">
              <span className={colors.textMuted}>LICENSE</span>
              <span>ACTIVATED</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
