(function lexicalPythonText(source) {
  const stack=[]; let i=0,line=1,strings=0,comments=0;
  const pairs={")":"(","]":"[","}":"{"};
  while(i<source.length) {
    const c=source[i];
    if(c==="\r"||c==="\t")throw new Error("unexpected CR/tab at "+line);
    if(c==="\n"){line++;i++;continue;}
    if(c==="#"){comments++;while(i<source.length&&source[i]!=="\n")i++;continue;}
    if(c==="'"||c==='"') {
      const triple=source.slice(i,i+3)===c+c+c, delimiter=triple?c+c+c:c;
      strings++;i+=delimiter.length;let closed=false;
      while(i<source.length) {
        if(source[i]==="\\"){if(source[i+1]==="\n")line++;i+=2;continue;}
        if(source.slice(i,i+delimiter.length)===delimiter){i+=delimiter.length;closed=true;break;}
        if(source[i]==="\n"){if(!triple)throw new Error("newline in single literal "+line);line++;}
        i++;
      }
      if(!closed)throw new Error("unclosed literal "+line);
      continue;
    }
    if("([{".includes(c))stack.push({c,line});
    else if(")]}".includes(c)){const previous=stack.pop();if(!previous||previous.c!==pairs[c])throw new Error("delimiter "+line);}
    i++;
  }
  if(stack.length)throw new Error("unclosed delimiter "+stack[stack.length-1].line);
  return{physical_lines:source.split("\n").length-1,strings,comments,balanced_delimiters:true,
    limit:"Lexical text inspection only; not Python AST parsing, import, compilation or execution."};
})