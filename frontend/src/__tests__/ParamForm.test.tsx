import { useState } from 'react'
import { describe, expect, it } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import { ParamForm, buildParams, defaultParamValues, isVisible, validateParams } from '../components/ParamForm'
import type { JsonObject, ToolParam } from '../lib/types'

// Mirrors split-pdf + a few other registry shapes from backend/config/tools.php
const PARAMS: ToolParam[] = [
  { key: 'mode', label: 'Split mode', type: 'select', options: ['ranges', 'every'], default: 'ranges' },
  { key: 'ranges', label: 'Ranges', type: 'text', show_if: { mode: 'ranges' } },
  { key: 'every', label: 'Pages per file', type: 'number', min: 1, default: 1, show_if: { mode: 'every' } },
  { key: 'password', label: 'Document password (if protected)', type: 'password', secret: true },
  { key: 'keep', label: 'Preserve', type: 'list', options: ['copyright', 'author'], default: ['copyright'] },
  { key: 'pages', label: 'Pages', type: 'pages' },
  { key: 'items', type: 'json' },
]

function Harness({ params = PARAMS }: { params?: ToolParam[] }) {
  const [values, setValues] = useState<JsonObject>(() => defaultParamValues(params))
  return <ParamForm params={params} values={values} onChange={setValues} idPrefix="t" />
}

describe('ParamForm', () => {
  it('renders labelled controls from the schema and hides json params', () => {
    render(<Harness />)
    expect(screen.getByLabelText('Split mode')).toHaveValue('ranges')
    expect(screen.getByLabelText('Ranges')).toBeInTheDocument()
    expect(screen.getByLabelText('Document password (if protected)')).toHaveAttribute('type', 'password')
    expect(screen.getByLabelText('Copyright')).toBeChecked()
    expect(screen.getByLabelText('Author')).not.toBeChecked()
    expect(screen.getByLabelText('Pages')).toBeInTheDocument()
    expect(screen.queryByLabelText(/items/i)).not.toBeInTheDocument()
  })

  it('applies show_if when the controlling value changes', () => {
    render(<Harness />)
    expect(screen.queryByLabelText('Pages per file')).not.toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Split mode'), { target: { value: 'every' } })
    expect(screen.getByLabelText('Pages per file')).toHaveValue(1)
    expect(screen.queryByLabelText('Ranges')).not.toBeInTheDocument()
  })

  it('renders find/replace rows and permission checkboxes', () => {
    render(<Harness params={[{ key: 'replacements', label: 'Replacements', type: 'replacements' }, { key: 'permissions', label: 'Allow', type: 'permissions' }]} />)
    expect(screen.getByLabelText('Find (row 1)')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /add replacement/i }))
    expect(screen.getByLabelText('Find (row 2)')).toBeInTheDocument()
    expect(screen.getByLabelText('Printing')).toBeChecked()
    expect(screen.getByLabelText('Copying text and images')).not.toBeChecked()
  })
})

describe('param helpers', () => {
  it('evaluates show_if', () => {
    expect(isVisible(PARAMS[1], { mode: 'ranges' })).toBe(true)
    expect(isVisible(PARAMS[1], { mode: 'every' })).toBe(false)
  })

  it('builds request params: hidden dropped, numbers typed, numeric select options preserved, blanks omitted', () => {
    const angle: ToolParam = { key: 'angle', label: 'Angle', type: 'select', options: [90, 180, 270], default: 90 }
    const out = buildParams([...PARAMS, angle], { mode: 'every', ranges: '1-3', every: '2', password: '', keep: ['author'], pages: '', angle: '180' })
    expect(out).toEqual({ mode: 'every', every: 2, keep: ['author'], angle: 180 })
  })

  it('validates required, numeric bounds and page ranges', () => {
    const params: ToolParam[] = [
      { key: 'pages', label: 'Pages', type: 'pages', required: true },
      { key: 'quality', label: 'Quality', type: 'number', min: 10, max: 100 },
    ]
    expect(validateParams(params, { pages: '', quality: '' })).toEqual({ pages: 'Pages is required.' })
    expect(validateParams(params, { pages: '1-x', quality: '5' })).toMatchObject({ quality: 'Quality must be at least 10.' })
    expect(validateParams(params, { pages: '1-x', quality: '50' }).pages).toBeDefined()
    expect(validateParams(params, { pages: '1-3', quality: '50' })).toEqual({})
  })
})
