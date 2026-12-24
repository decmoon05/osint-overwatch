import { MapContainer, TileLayer, Marker, Popup, Polyline } from "react-leaflet";
import L from "leaflet";
import "leaflet/dist/leaflet.css";
import { useApi } from "../../hooks/useApi";
import { getThreatMapData } from "../../api/endpoints";
import type { ThreatMapData } from "../../api/types";
import { Globe } from "lucide-react";

// Default map center (Seoul)
const DEFAULT_CENTER: [number, number] = [37.5665, 126.9780];

const blueIcon = new L.DivIcon({
  html: '<div style="width:14px;height:14px;background:#00daf3;border:2px solid rgba(0,218,243,0.3);box-shadow:0 0 12px #00daf3"></div>',
  className: "",
  iconSize: [14, 14],
  iconAnchor: [7, 7],
});

const severityIcons: Record<string, L.DivIcon> = {
  critical: new L.DivIcon({
    html: '<div style="width:10px;height:10px;background:#ff6b6b;box-shadow:0 0 8px #ff6b6b"></div>',
    className: "",
    iconSize: [10, 10],
    iconAnchor: [5, 5],
  }),
  high: new L.DivIcon({
    html: '<div style="width:8px;height:8px;background:#ffb4ab;box-shadow:0 0 6px #ffb4ab"></div>',
    className: "",
    iconSize: [8, 8],
    iconAnchor: [4, 4],
  }),
  medium: new L.DivIcon({
    html: '<div style="width:6px;height:6px;background:#ffd666;box-shadow:0 0 4px #ffd666"></div>',
    className: "",
    iconSize: [6, 6],
    iconAnchor: [3, 3],
  }),
};

const severityColors: Record<string, string> = {
  critical: "rgba(255, 107, 107, 0.35)",
  high: "rgba(255, 180, 171, 0.25)",
  medium: "rgba(255, 214, 102, 0.20)",
};

export default function ThreatMap() {
  const { data, loading, error } = useApi<ThreatMapData>(getThreatMapData);

  const campus: [number, number] = data
    ? [data.campus.lat, data.campus.lng]
    : DEFAULT_CENTER;
  const threats = data?.threats ?? [];

  return (
    <div
      className="ghost-border overflow-hidden"
      style={{ background: "var(--color-surface)", height: 420 }}
    >
      {/* Panel header */}
      <div
        className="px-5 py-3 flex items-center justify-between ghost-border-bottom"
      >
        <div className="flex items-center gap-2">
          <Globe size={14} style={{ color: "var(--color-primary)", opacity: 0.7 }} />
          <h3
            className="text-xs font-semibold tracking-widest uppercase"
            style={{ fontFamily: "var(--font-display)", color: "var(--color-text-dim)" }}
          >
            THREAT INTELLIGENCE MAP
          </h3>
        </div>
        <span className="metric-label">
          {loading ? "LOADING..." : error ? "API ERROR" : `${threats.length} ACTIVE SOURCES`}
        </span>
      </div>

      <MapContainer
        center={[30, 30]}
        zoom={2}
        style={{ height: "calc(100% - 42px)", width: "100%" }}
        scrollWheelZoom={true}
      >
        <TileLayer
          className="dark-tiles"
          url="https://tile.openstreetmap.org/{z}/{x}/{y}.png"
          attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors'
        />

        {/* Target — Primary marker */}
        <Marker position={campus} icon={blueIcon}>
          <Popup>
            <strong>TARGET</strong><br />
            Monitoring Target
          </Popup>
        </Marker>

        {/* Threat sources — severity-colored markers + connection lines */}
        {threats.map((t) => (
          <div key={`${t.ip}-${t.title}`}>
            <Marker
              position={[t.lat, t.lng]}
              icon={severityIcons[t.severity] ?? severityIcons.medium}
            >
              <Popup>
                <strong>{t.ip}</strong><br />
                {t.title}<br />
                Severity: {t.severity.toUpperCase()}<br />
                Country: {t.country}<br />
                Source: {t.source}
              </Popup>
            </Marker>
            <Polyline
              positions={[[t.lat, t.lng], campus]}
              color={severityColors[t.severity] ?? severityColors.medium}
              weight={1}
              dashArray="4 8"
            />
          </div>
        ))}
      </MapContainer>
    </div>
  );
}
