import { BrowserRouter, Routes, Route } from "react-router-dom";
import { ToastProvider } from "./components/shared/ToastContext";
import { AccessModeProvider } from "./hooks/useAccessMode";
import { DomainProvider } from "./contexts/DomainContext";
import LoginModal from "./components/shared/LoginModal";
import AppLayout from "./components/layout/AppLayout";
import Dashboard from "./pages/Dashboard";
import Assets from "./pages/Assets";
import Threats from "./pages/Threats";
import Operations from "./pages/Operations";
import Reports from "./pages/Reports";
import Documentation from "./pages/Documentation";
import Domains from "./pages/Domains";

function App() {
  return (
    <ToastProvider>
      <AccessModeProvider>
      <DomainProvider>
      <LoginModal />
      <BrowserRouter>
        <Routes>
          <Route element={<AppLayout />}>
            <Route path="/" element={<Dashboard />} />
            <Route path="/assets" element={<Assets />} />
            <Route path="/threats" element={<Threats />} />
            <Route path="/operations" element={<Operations />} />
            <Route path="/domains" element={<Domains />} />
            <Route path="/reports" element={<Reports />} />
            <Route path="/docs" element={<Documentation />} />
          </Route>
        </Routes>
      </BrowserRouter>
      </DomainProvider>
      </AccessModeProvider>
    </ToastProvider>
  );
}

export default App;
