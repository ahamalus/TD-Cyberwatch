<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Invoice {{ $invoice->number }}</title>
<style>
body{font-family:-apple-system,Segoe UI,Inter,Arial,sans-serif;color:#0b1b3f;max-width:760px;margin:40px auto;padding:0 24px}
h1{font-size:22px;margin:0}.muted{color:#5b6b8c}table{width:100%;border-collapse:collapse;margin-top:24px}
th,td{text-align:left;padding:10px;border-bottom:1px solid #e3e8f2}th{font-size:12px;text-transform:uppercase;color:#5b6b8c}
.right{text-align:right}.badge{display:inline-block;padding:2px 10px;border-radius:999px;background:#dcfce7;color:#166534;font-size:12px}
header{display:flex;justify-content:space-between;align-items:flex-start;border-bottom:2px solid #1d4ed8;padding-bottom:16px}
@media print{body{margin:0}}
</style></head><body>
<header><div><h1>{{ $company['name'] }} MetaStudio</h1><div class="muted">{{ $company['address'] }}</div>
@if($company['tax_id'])<div class="muted">Tax ID: {{ $company['tax_id'] }}</div>@endif</div>
<div class="right"><strong>{{ $invoice->status === 'paid' ? 'Receipt' : 'Invoice' }}</strong><br>{{ $invoice->number }}<br>
<span class="muted">Issued {{ $invoice->issued_at->toFormattedDateString() }}</span><br>
@if($invoice->status === 'paid')<span class="badge">Paid {{ optional($invoice->paid_at)->toFormattedDateString() }}</span>@endif</div></header>
<p><strong>Billed to</strong><br>{{ $invoice->billing_details['name'] ?? '' }}<br>{{ $invoice->billing_details['email'] ?? '' }}</p>
<table><thead><tr><th>Description</th><th class="right">Amount</th></tr></thead><tbody>
@foreach($invoice->lines as $line)<tr><td>{{ $line['description'] }}</td><td class="right">{{ $invoice->currency }} {{ number_format($line['amount_minor'] / 100, 2) }}</td></tr>@endforeach
<tr><td class="right">Tax</td><td class="right">{{ $invoice->currency }} {{ number_format($invoice->tax_minor / 100, 2) }}</td></tr>
<tr><th class="right">Total</th><th class="right">{{ $invoice->currency }} {{ number_format($invoice->total_minor / 100, 2) }}</th></tr>
</tbody></table></body></html>
