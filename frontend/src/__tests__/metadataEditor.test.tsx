import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { MetadataEditForm } from '../components/tool-ui/MetadataEditor'
import { buildEditParams, currentValues, editableFields, toDatetimeLocal } from '../lib/metadataEditor'

// Shape of a metadata.extract result (processing/app/ops/metadata.py) for a JPEG
const report = {
  summary: { title: 'Sunset', camera: 'Canon EOS R5' },
  gps: { latitude: 6.5244, longitude: 3.3792 },
  groups: {
    IFD0: { Make: 'Canon', Model: 'Canon EOS R5', Artist: 'Ada', Software: 'Lightroom' },
    ExifIFD: { DateTimeOriginal: '2024:05:01 10:30:00', ExposureTime: '1/200' },
    'XMP-dc': { Title: 'Sunset' },
    System: { FileSize: '2.1 MB' },
  },
  editable: {
    engine: 'exiftool',
    writable: true,
    fields: {
      title: { label: 'Title', type: 'text' },
      author: { label: 'Author / Artist', type: 'text' },
      date_taken: { label: 'Date taken', type: 'datetime' },
      gps: { label: 'GPS coordinates', type: 'gps' },
    },
  },
}

describe('metadata editor', () => {
  it('only renders controls for fields declared writable', () => {
    render(<MetadataEditForm report={report as never} changes={{}} onChange={() => undefined} />)
    expect(screen.getByLabelText('Title')).toHaveValue('Sunset')
    expect(screen.getByLabelText('Author / Artist')).toHaveValue('Ada')
    expect((screen.getByLabelText('Date taken') as HTMLInputElement).value).toMatch(/^2024-05-01T10:30/)
    expect(screen.getByLabelText('Latitude')).toHaveValue(6.5244)
    // Present in the file but not writable for this format → no control
    expect(screen.queryByLabelText(/exposure/i)).not.toBeInTheDocument()
    expect(screen.queryByLabelText(/camera model/i)).not.toBeInTheDocument()
    expect(screen.queryByLabelText(/software/i)).not.toBeInTheDocument()
    expect(screen.getAllByTestId(/^field-/)).toHaveLength(4)
  })

  it('shows the unsupported reason when nothing is writable', () => {
    render(<MetadataEditForm report={{ editable: { writable: false, fields: {}, reason: "Metadata writing is not supported for 'avi' files." } } as never} changes={{}} onChange={() => undefined} />)
    expect(screen.getByText(/not supported for 'avi'/)).toBeInTheDocument()
    expect(screen.queryByRole('textbox')).not.toBeInTheDocument()
  })

  it('reads current values from groups, gps and office properties', () => {
    expect(currentValues(report as never)).toMatchObject({ title: 'Sunset', author: 'Ada', date_taken: '2024:05:01 10:30:00', gps: { latitude: 6.5244, longitude: 3.3792 } })
    const office = { office_properties: { title: 'Q3 report', company: 'Acme' }, editable: { writable: true, fields: { title: { label: 'Title', type: 'text' }, company: { label: 'Company', type: 'text' } } } }
    expect(currentValues(office as never)).toEqual({ title: 'Q3 report', company: 'Acme' })
  })

  it('builds {set, remove} restricted to writable fields with typed values', () => {
    const fields = editableFields({ editable: { writable: true, fields: { title: { label: 'Title', type: 'text' }, keywords: { label: 'Keywords', type: 'list' }, orientation: { label: 'Orientation', type: 'number' }, date_taken: { label: 'Date', type: 'datetime' }, gps: { label: 'GPS', type: 'gps' } } } })
    const out = buildEditParams(
      {
        title: { op: 'set', value: 'New' },
        keywords: { op: 'set', value: 'a, b,,c' },
        orientation: { op: 'set', value: '6' },
        date_taken: { op: 'set', value: '2024-05-01T10:30' },
        gps: { op: 'remove' },
        hacked: { op: 'set', value: 'x' },
      },
      fields,
    )
    expect(out).toEqual({ set: { title: 'New', keywords: ['a', 'b', 'c'], orientation: 6, date_taken: '2024-05-01T10:30:00' }, remove: ['gps'] })
  })

  it('converts EXIF and PDF dates for datetime-local inputs', () => {
    expect(toDatetimeLocal('2024:05:01 10:30:00')).toBe('2024-05-01T10:30:00')
    expect(toDatetimeLocal("D:20240501103000+01'00'")).toBe('2024-05-01T10:30:00')
    expect(toDatetimeLocal('garbage')).toBe('')
  })
})
