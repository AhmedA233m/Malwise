import { useState } from "react";
import { NavLink } from "react-router-dom";

export default function Navbar() {
  return (
    <aside className="sidebar" aria-label="Main menu">
      <div className="brand">MALWISE</div>

      <nav className="sidebar-nav">
        <NavLink
          to="/"
          end
          data-tip="Dashboard"
          className={({ isActive }) => `menu-item ${isActive ? "active" : ""}`}
        >
          <span className="menu-icon" aria-hidden="true">⌂</span>
          <span className="menu-label">Dashboard</span>
        </NavLink>
        <NavLink
          to="/history"
          data-tip="History"
          className={({ isActive }) => `menu-item ${isActive ? "active" : ""}`}
        >
          <span className="menu-icon" aria-hidden="true">◷</span>
          <span className="menu-label">History</span>
        </NavLink>
        <NavLink
          to="/settings"
          data-tip="Settings"
          className={({ isActive }) => `menu-item ${isActive ? "active" : ""}`}
        >
          <span className="menu-icon" aria-hidden="true">⚙</span>
          <span className="menu-label">Settings</span>
        </NavLink>
      </nav>
    </aside>
  );
}