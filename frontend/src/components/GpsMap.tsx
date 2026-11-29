import { useEffect, useRef } from 'react'
import L from 'leaflet'
import 'leaflet/dist/leaflet.css'

/** OpenStreetMap view of a coordinate. Only rendered when GPS metadata is actually present. */
export function GpsMap({ latitude, longitude, label }: { latitude: number; longitude: number; label?: string }) {
  const el = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!el.current) return
    const map = L.map(el.current, { scrollWheelZoom: false, attributionControl: true }).setView([latitude, longitude], 14)
    L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
      maxZoom: 19,
      attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors',
    }).addTo(map)
    L.circleMarker([latitude, longitude], { radius: 9, color: '#1d4ed8', weight: 3, fillColor: '#60a5fa', fillOpacity: 0.7 })
      .addTo(map)
      .bindTooltip(label ?? `${latitude.toFixed(6)}, ${longitude.toFixed(6)}`)
    return () => {
      map.remove()
    }
  }, [latitude, longitude, label])
  return (
    <div>
      <div ref={el} className="h-64 w-full overflow-hidden rounded-xl border border-border sm:h-80" role="region" aria-label={`Map showing location ${latitude.toFixed(5)}, ${longitude.toFixed(5)}`} />
      <p className="mt-1.5 text-xs text-muted">Map tiles are loaded by your browser from OpenStreetMap, which receives the map area being viewed.</p>
    </div>
  )
}
