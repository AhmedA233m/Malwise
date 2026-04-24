import React from 'react';
import { 
  Shield, 
  FolderSearch, 
  Clock, 
  Settings, 
  ChevronRight,
  Cpu,
  HardDrive
} from 'lucide-react';

export function Sidebar({ activeTab, setActiveTab, colors }) {
  const navItems = [
    { id: 'scanner', icon: FolderSearch, label: 'SCANNER' },
    { id: 'history', icon: Clock, label: 'HISTORY' },
    { id: 'settings', icon: Settings, label: 'CONFIG' },
  ];

  return (
    <aside className={`w-64 border-r ${colors.border} ${colors.bgSecondary} p-4 flex flex-col`}>
      {/* Logo */}
      <div className={`mb-8 p-4 border ${colors.border} ${colors.bgSecondary}`}>
        <div className="flex items-center gap-3">
          <Shield className="w-6 h-6" />
          <div>
            <div className="text-lg font-bold tracking-wider">MALWISE</div>
            <div className={`text-[10px] ${colors.textMuted} tracking-[0.2em]`}>THREAT DETECTOR</div>
          </div>
        </div>
      </div>

      {/* System Status */}
      <div className={`mb-6 p-3 border ${colors.border} text-xs space-y-2`}>
        <div className="flex items-center justify-between">
          <span className={colors.textMuted}>STATUS</span>
          <span className="flex items-center gap-1">
            <span className="w-2 h-2 rounded-full bg-green-500 animate-pulse" />
            ONLINE
          </span>
        </div>
        <div className="flex items-center justify-between">
          <span className={colors.textMuted}>UPTIME</span>
          <span>847:23:15</span>
        </div>
        <div className="flex items-center justify-between">
          <span className={colors.textMuted}>THREATS</span>
          <span className="text-red-400">0 ACTIVE</span>
        </div>
      </div>

      {/* Navigation */}
      <nav className="flex-1 space-y-1">
        {navItems.map((item) => (
          <button
            key={item.id}
            onClick={() => setActiveTab(item.id)}
            className={`w-full flex items-center gap-3 px-3 py-2 text-sm transition-all ${
              activeTab === item.id
                ? `${colors.active} border-l-2 ${colors.activeBorder} ${colors.activeText}`
                : `${colors.textMuted} ${colors.hover}`
            }`}
          >
            <item.icon className="w-4 h-4" />
            <span>{item.label}</span>
            {activeTab === item.id && <ChevronRight className="w-3 h-3 ml-auto" />}
          </button>
        ))}
      </nav>

      {/* System Resources */}
      <div className={`mt-auto pt-4 border-t ${colors.border} text-xs space-y-2`}>
        <div className="flex items-center gap-2">
          <Cpu className={`w-3 h-3 ${colors.textMuted}`} />
          <div className={`flex-1 h-1 ${colors.progressBg} rounded`}>
            <div className={`h-full w-1/4 ${colors.progressFill} rounded`} />
          </div>
          <span>23%</span>
        </div>
        <div className="flex items-center gap-2">
          <HardDrive className={`w-3 h-3 ${colors.textMuted}`} />
          <div className={`flex-1 h-1 ${colors.progressBg} rounded`}>
            <div className={`h-full w-2/3 ${colors.progressFill} rounded`} />
          </div>
          <span>67%</span>
        </div>
      </div>
    </aside>
  );
}
