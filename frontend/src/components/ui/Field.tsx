import { forwardRef, useId, useState, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes } from 'react'
import clsx from 'clsx'
import { Eye, EyeOff } from 'lucide-react'

export const controlClass =
  'block w-full rounded-xl border border-border bg-surface px-3 py-2 text-sm text-fg placeholder:text-muted/80 shadow-sm ' +
  'focus:outline-none focus-visible:outline-none focus:ring-2 focus:ring-ring/60 focus:border-ring disabled:opacity-60 aria-[invalid=true]:border-danger'

interface FieldWrapProps {
  id: string
  label?: ReactNode
  help?: ReactNode
  error?: string
  required?: boolean
  children: ReactNode
  className?: string
  labelHidden?: boolean
}

export function FieldWrap({ id, label, help, error, required, children, className, labelHidden }: FieldWrapProps) {
  return (
    <div className={clsx('space-y-1.5', className)}>
      {label && (
        <label htmlFor={id} className={clsx('block text-sm font-medium text-fg', labelHidden && 'sr-only')}>
          {label}
          {required && <span className="text-danger" aria-hidden> *</span>}
        </label>
      )}
      {children}
      {help && !error && (
        <p id={`${id}-help`} className="text-xs text-muted">
          {help}
        </p>
      )}
      {error && (
        <p id={`${id}-error`} className="text-xs font-medium text-danger" role="alert">
          {error}
        </p>
      )}
    </div>
  )
}

function describedBy(id: string, help?: ReactNode, error?: string) {
  return [error ? `${id}-error` : null, help && !error ? `${id}-help` : null].filter(Boolean).join(' ') || undefined
}

export interface InputProps extends InputHTMLAttributes<HTMLInputElement> {
  label?: ReactNode
  help?: ReactNode
  error?: string
  wrapClassName?: string
  labelHidden?: boolean
}

export const Input = forwardRef<HTMLInputElement, InputProps>(function Input({ label, help, error, id, className, wrapClassName, required, labelHidden, ...rest }, ref) {
  const auto = useId()
  const fid = id ?? auto
  return (
    <FieldWrap id={fid} label={label} help={help} error={error} required={required} className={wrapClassName} labelHidden={labelHidden}>
      <input ref={ref} id={fid} required={required} aria-invalid={!!error || undefined} aria-describedby={describedBy(fid, help, error)} className={clsx(controlClass, 'h-10', className)} {...rest} />
    </FieldWrap>
  )
})

export const PasswordInput = forwardRef<HTMLInputElement, InputProps>(function PasswordInput({ label, help, error, id, className, wrapClassName, required, ...rest }, ref) {
  const auto = useId()
  const fid = id ?? auto
  const [show, setShow] = useState(false)
  return (
    <FieldWrap id={fid} label={label} help={help} error={error} required={required} className={wrapClassName}>
      <div className="relative">
        <input
          ref={ref}
          id={fid}
          type={show ? 'text' : 'password'}
          required={required}
          aria-invalid={!!error || undefined}
          aria-describedby={describedBy(fid, help, error)}
          className={clsx(controlClass, 'h-10 pr-10', className)}
          {...rest}
        />
        <button
          type="button"
          onClick={() => setShow((s) => !s)}
          className="absolute inset-y-0 right-0 flex w-10 items-center justify-center rounded-r-xl text-muted hover:text-fg"
          aria-label={show ? 'Hide password' : 'Show password'}
          aria-pressed={show}
        >
          {show ? <EyeOff className="h-4 w-4" aria-hidden /> : <Eye className="h-4 w-4" aria-hidden />}
        </button>
      </div>
    </FieldWrap>
  )
})

export interface TextareaProps extends TextareaHTMLAttributes<HTMLTextAreaElement> {
  label?: ReactNode
  help?: ReactNode
  error?: string
  wrapClassName?: string
}

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaProps>(function Textarea({ label, help, error, id, className, wrapClassName, required, rows = 4, ...rest }, ref) {
  const auto = useId()
  const fid = id ?? auto
  return (
    <FieldWrap id={fid} label={label} help={help} error={error} required={required} className={wrapClassName}>
      <textarea ref={ref} id={fid} rows={rows} required={required} aria-invalid={!!error || undefined} aria-describedby={describedBy(fid, help, error)} className={clsx(controlClass, className)} {...rest} />
    </FieldWrap>
  )
})

export interface SelectProps extends SelectHTMLAttributes<HTMLSelectElement> {
  label?: ReactNode
  help?: ReactNode
  error?: string
  wrapClassName?: string
  options: { value: string; label: string }[]
  labelHidden?: boolean
}

export const Select = forwardRef<HTMLSelectElement, SelectProps>(function Select({ label, help, error, id, className, wrapClassName, options, required, labelHidden, ...rest }, ref) {
  const auto = useId()
  const fid = id ?? auto
  return (
    <FieldWrap id={fid} label={label} help={help} error={error} required={required} className={wrapClassName} labelHidden={labelHidden}>
      <select ref={ref} id={fid} required={required} aria-invalid={!!error || undefined} aria-describedby={describedBy(fid, help, error)} className={clsx(controlClass, 'h-10 pr-8', className)} {...rest}>
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </FieldWrap>
  )
})

export function Checkbox({ label, description, className, id, ...rest }: InputHTMLAttributes<HTMLInputElement> & { label: ReactNode; description?: ReactNode }) {
  const auto = useId()
  const fid = id ?? auto
  return (
    <div className={clsx('flex items-start gap-3', className)}>
      <input id={fid} type="checkbox" className="mt-0.5 h-4 w-4 shrink-0 rounded border-border text-primary accent-[rgb(var(--c-primary))] focus-visible:outline-ring" aria-describedby={description ? `${fid}-d` : undefined} {...rest} />
      <div className="min-w-0">
        <label htmlFor={fid} className="text-sm font-medium text-fg">
          {label}
        </label>
        {description && (
          <p id={`${fid}-d`} className="text-xs text-muted">
            {description}
          </p>
        )}
      </div>
    </div>
  )
}

export function Toggle({ checked, onChange, label, description, id, disabled }: { checked: boolean; onChange: (v: boolean) => void; label: ReactNode; description?: ReactNode; id?: string; disabled?: boolean }) {
  const auto = useId()
  const fid = id ?? auto
  return (
    <div className="flex items-start justify-between gap-4">
      <div className="min-w-0">
        <span id={`${fid}-l`} className="text-sm font-medium text-fg">
          {label}
        </span>
        {description && (
          <p id={`${fid}-d`} className="text-xs text-muted">
            {description}
          </p>
        )}
      </div>
      <button
        id={fid}
        type="button"
        role="switch"
        aria-checked={checked}
        aria-labelledby={`${fid}-l`}
        aria-describedby={description ? `${fid}-d` : undefined}
        disabled={disabled}
        onClick={() => onChange(!checked)}
        className={clsx(
          'relative inline-flex h-6 w-11 shrink-0 items-center rounded-full border transition-colors disabled:opacity-50',
          checked ? 'border-primary bg-primary' : 'border-border bg-surface-2',
        )}
      >
        <span className={clsx('inline-block h-4 w-4 rounded-full bg-white shadow transition-transform', checked ? 'translate-x-6' : 'translate-x-1')} />
      </button>
    </div>
  )
}
