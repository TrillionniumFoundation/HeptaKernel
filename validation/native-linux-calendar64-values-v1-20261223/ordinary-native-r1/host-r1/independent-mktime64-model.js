function calendarMktime64Words(raw) {
 if(raw.length!==6||raw.some(x=>x<0n||x>((1n<<64n)-1n)))throw Error("six u64 words required");
 const mask=(1n<<32n)-1n;let[y,m,d,h,min,s]=raw.map(x=>x&mask);
 m=(m-2n)&mask;const wrappedMonthBranch=m===0n||m>=(1n<<31n);
 if(wrappedMonthBranch){m=(m+12n)&mask;y=(y-1n)&mask;}
 const monthContribution=((367n*m)&mask)/12n;
 const calendarDays=(y/4n-y/100n+y/400n+monthContribution+d)&mask;
 const yearDays=(365n*y)&mask;
 const signed=((((calendarDays+yearDays-719499n)*24n+h)*60n+min)*60n+s);
 return{signed,u64:signed&((1n<<64n)-1n),wrappedMonthBranch};
}