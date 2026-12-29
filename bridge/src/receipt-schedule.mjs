// Only an unanswered transcript-backed delivery arms this schedule. The
// authentication, receipt checks and Guard clocks are independent of it.
export class ReceiptSchedule {
  constructor(){ this.reset(); }
  reset(){ this.interval=250; this.still=0; }
  afterScan(progress) {
    if(progress){ this.reset(); return; }
    if(++this.still>=8) this.interval=Math.min(this.interval*2,4000);
  }
}
