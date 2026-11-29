import { describe, expect, it } from 'vitest'
import { toPagesParam } from '../components/tool-ui/PdfOrganizer'
import { parseCitations } from '../components/tool-ui/AiChat'
import { buildEditorParams } from '../components/tool-ui/PdfEditor'
import { acceptsFile, suggestTools } from '../lib/tools'
import type { Tool } from '../lib/types'

const tool = (slug: string, accepts: string[], popular = false) => ({ slug, name: slug, accepts, popular, enabled: true }) as unknown as Tool

describe('tool helpers', () => {
  it('maps organiser state to params.pages', () => {
    expect(
      toPagesParam([
        { id: 'a', page: 2, rotate: 0 },
        { id: 'b', page: 1, rotate: -90 },
        { id: 'c', blank: true, rotate: 0 },
        { id: 'd', page: 1, rotate: 450 },
      ]),
    ).toEqual([{ page: 2 }, { page: 1, rotate: 270 }, { blank: true, size_of: 1 }, { page: 1, rotate: 90 }])
  })

  it('extracts page citations from AI answers', () => {
    const parts = parseCitations('The fee is $500 [Page 3] and renews yearly (p. 7).')
    expect(parts.filter((p) => p.t === 'cite').map((p) => (p as { page: number }).page)).toEqual([3, 7])
  })

  it('builds add-text and create-form payloads', () => {
    expect(buildEditorParams('add-text-pdf', [{ id: '1', page: 2, type: 'text', point: [72, 100], text: 'Hi', size: 14, color: '#000000' }])).toEqual({ items: [{ page: 2, x: 72, y: 100, text: 'Hi', size: 14, color: '#000000' }] })
    expect(buildEditorParams('create-pdf-form', [{ id: '1', page: 1, type: 'field', rect: [10, 20, 110, 40], name: 'email', fieldType: 'text' }])).toEqual({ fields: [{ page: 1, name: 'email', type: 'text', rect: [10, 20, 110, 40] }] })
  })

  it('matches files to tools by extension', () => {
    const tools = [tool('compress-pdf', ['pdf'], true), tool('hash', ['*']), tool('resize-image', ['jpg', 'png'])]
    expect(acceptsFile(tools[0], 'Report.PDF')).toBe(true)
    expect(acceptsFile(tools[2], 'photo.jpeg')).toBe(true)
    expect(suggestTools(tools, 'pdf').map((t) => t.slug)).toEqual(['compress-pdf', 'hash'])
  })
})
