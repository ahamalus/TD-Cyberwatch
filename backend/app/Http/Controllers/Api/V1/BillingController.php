<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Http\Present;
use App\Models\Invoice;
use App\Models\Payment;
use App\Models\Plan;
use App\Services\AuditLogger;
use App\Services\Billing\BillingService;
use App\Services\CreditService;
use App\Services\PlanService;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;

class BillingController extends Controller
{
    public function show(Request $request, PlanService $plans, CreditService $credits, BillingService $billing)
    {
        $u = $request->user();
        $sub = $plans->subscriptionFor($u);

        return response()->json([
            'plan' => Present::plan($plans->planFor($u)),
            'subscription' => $sub ? ['uuid' => $sub->uuid, 'status' => $sub->status, 'interval' => $sub->interval, 'gateway' => $sub->gateway,
                'current_period_end' => $sub->current_period_end, 'cancel_at_period_end' => $sub->cancel_at_period_end,
                'scheduled_plan' => $sub->scheduledPlan?->slug, 'scheduled_interval' => $sub->scheduled_interval] : null,
            'tax_rates' => config('metastudio.billing.tax_rates'),
            'credits_balance' => $credits->balance($u),
            'invoices' => Invoice::where('user_id', $u->id)->latest('id')->limit(50)->get(['uuid', 'number', 'total_minor', 'currency', 'status', 'issued_at'])
                ->map(fn ($i) => ['uuid' => $i->uuid, 'number' => $i->number, 'total' => $i->total_minor / 100, 'currency' => $i->currency, 'status' => $i->status, 'issued_at' => $i->issued_at]),
            'payments' => Payment::where('user_id', $u->id)->latest('id')->limit(50)->get()
                ->map(fn ($p) => ['uuid' => $p->uuid, 'reference' => $p->reference, 'amount' => $p->amount_minor / 100, 'currency' => $p->currency,
                    'status' => $p->status, 'purpose' => $p->purpose, 'gateway' => $p->gateway, 'paid_at' => $p->paid_at, 'created_at' => $p->created_at]),
            'gateways' => $billing->availableGateways(),
            'credit_packs' => collect(config('metastudio.billing.credit_packs'))->map(fn ($p, $k) => ['pack' => (string) $k, 'credits' => $p['credits'],
                'prices' => array_map(fn ($v) => $v / 100, $p['prices'])])->values(),
        ]);
    }

    public function checkout(Request $request, BillingService $billing)
    {
        $data = $request->validate(['plan' => ['required', 'exists:plans,slug'], 'interval' => ['required', 'in:monthly,yearly'],
            'gateway' => ['nullable', 'in:paystack,stripe'], 'currency' => ['nullable', 'string', 'size:3']]); // gateway only needed when a payment is due

        return response()->json($billing->startSubscription($request->user(), Plan::where('slug', $data['plan'])->first(), $data['interval'],
            $data['gateway'] ?? '', strtoupper($data['currency'] ?? 'USD')));
    }

    public function quote(Request $request, BillingService $billing)
    {
        $d = $request->validate(['plan' => ['required', 'exists:plans,slug'], 'interval' => ['required', 'in:monthly,yearly'], 'currency' => ['required', 'size:3']]);

        return response()->json(['data' => $billing->quote($request->user(), Plan::where('slug', $d['plan'])->first(), $d['interval'], strtoupper($d['currency']))]);
    }

    public function credits(Request $request, BillingService $billing)
    {
        $data = $request->validate(['pack' => ['required', 'string'], 'gateway' => ['required', 'in:paystack,stripe'], 'currency' => ['required', 'size:3']]);

        return response()->json($billing->buyCredits($request->user(), $data['pack'], $data['gateway'], strtoupper($data['currency'])));
    }

    public function cancel(Request $request, PlanService $plans)
    {
        $sub = $plans->subscriptionFor($request->user()) ?? abort(404);
        $sub->update(['cancel_at_period_end' => true, 'cancelled_at' => now()]);
        AuditLogger::log('billing.cancel_requested', $sub);

        return response()->json(['message' => 'Your subscription will end on '.optional($sub->current_period_end)->toFormattedDateString().'.']);
    }

    public function resume(Request $request, PlanService $plans)
    {
        $sub = $plans->subscriptionFor($request->user()) ?? abort(404);
        $sub->update(['cancel_at_period_end' => false, 'cancelled_at' => null]);

        return response()->json(['message' => 'Your subscription will renew automatically.']);
    }

    /** Printable HTML invoice/receipt (browsers can save as PDF). */
    public function invoice(Request $request, string $uuid)
    {
        $inv = Invoice::where('uuid', $uuid)->where('user_id', $request->user()->id)->firstOrFail();

        return response()->view('invoice', ['invoice' => $inv, 'company' => config('metastudio.billing.company')])
            ->header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'");
    }

    public function webhook(Request $request, string $gateway, BillingService $billing)
    {
        $event = $billing->gateway($gateway)->parseWebhook($request);
        if ($event === null) {
            Log::warning('Rejected billing webhook with invalid signature', ['gateway' => $gateway, 'ip' => $request->ip()]);

            return response()->json(['message' => 'Invalid signature'], 400);
        }
        if ($event['type'] !== 'ignored') {
            $billing->handle($gateway, $event);
        }

        return response()->json(['received' => true]);
    }
}
