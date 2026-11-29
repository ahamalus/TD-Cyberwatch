import { useEffect, useRef, useState } from 'react'
import { Eraser } from 'lucide-react'
import { Button } from './ui'

/** Canvas signature pad (pointer + touch). Emits a transparent PNG data URL, or null when cleared. */
export function SignaturePad({ onChange, height = 160, label = 'Signature drawing area' }: { onChange: (dataUrl: string | null) => void; height?: number; label?: string }) {
  const canvas = useRef<HTMLCanvasElement>(null)
  const drawing = useRef(false)
  const [empty, setEmpty] = useState(true)
  useEffect(() => {
    const c = canvas.current
    if (!c) return
    const dpr = Math.min(window.devicePixelRatio || 1, 2)
    const w = c.clientWidth
    c.width = w * dpr
    c.height = height * dpr
    const ctx = c.getContext('2d')
    if (!ctx) return
    ctx.scale(dpr, dpr)
    ctx.lineWidth = 2.4
    ctx.lineCap = 'round'
    ctx.lineJoin = 'round'
    ctx.strokeStyle = '#0b1b3f'
  }, [height])
  const pos = (e: React.PointerEvent) => {
    const r = canvas.current!.getBoundingClientRect()
    return [e.clientX - r.left, e.clientY - r.top] as const
  }
  const clear = () => {
    const c = canvas.current
    const ctx = c?.getContext('2d')
    if (!c || !ctx) return
    ctx.save()
    ctx.setTransform(1, 0, 0, 1, 0, 0)
    ctx.clearRect(0, 0, c.width, c.height)
    ctx.restore()
    setEmpty(true)
    onChange(null)
  }
  return (
    <div>
      <canvas
        ref={canvas}
        role="img"
        aria-label={`${label}. Draw with a mouse, pen or finger; use the typed option if you prefer the keyboard.`}
        className="w-full touch-none rounded-xl border border-dashed border-border bg-white"
        style={{ height }}
        onPointerDown={(e) => {
          const ctx = canvas.current?.getContext('2d')
          if (!ctx) return
          canvas.current!.setPointerCapture(e.pointerId)
          drawing.current = true
          const [x, y] = pos(e)
          ctx.beginPath()
          ctx.moveTo(x, y)
        }}
        onPointerMove={(e) => {
          if (!drawing.current) return
          const ctx = canvas.current?.getContext('2d')
          if (!ctx) return
          const [x, y] = pos(e)
          ctx.lineTo(x, y)
          ctx.stroke()
        }}
        onPointerUp={() => {
          if (!drawing.current) return
          drawing.current = false
          setEmpty(false)
          onChange(canvas.current!.toDataURL('image/png'))
        }}
      />
      <div className="mt-2 flex items-center justify-between">
        <p className="text-xs text-muted">{empty ? 'Sign inside the box.' : 'Signature captured.'}</p>
        <Button size="sm" variant="ghost" onClick={clear} icon={<Eraser className="h-4 w-4" aria-hidden />} disabled={empty}>
          Clear
        </Button>
      </div>
    </div>
  )
}

export function dataUrlToFile(dataUrl: string, name: string): File {
  const [head, b64] = dataUrl.split(',')
  const mime = /data:(.*?);/.exec(head)?.[1] ?? 'image/png'
  const bin = atob(b64)
  const bytes = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i)
  return new File([bytes], name, { type: mime })
}
