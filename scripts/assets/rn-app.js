const config = { showRealApp: false, useRazorpay: true, webviewCheckoutUrl: "https://pay.example-live.in/h5/recharge?amount=99", talktimeRate: 5 };
function openRecharge() { const base = "https://m.livezone.app"; return base + "/first-recharge"; }
const labels = ["Random video chat with strangers", "Withdraw to bank", "Rate us 5 stars and get 100 free coins", "充值", "ユニコード"];
globalThis.onPaySuccess = function (r) { return r.amountInRupees * config.talktimeRate; };
print(JSON.stringify(config), openRecharge(), labels.length);
