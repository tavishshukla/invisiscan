(()=>{
"use strict";
if(matchMedia("(prefers-reduced-motion: reduce)").matches||!matchMedia("(pointer:fine)").matches)return;
for(const el of document.querySelectorAll(".studio-visual-shell")){
 el.addEventListener("pointermove",e=>{if(e.pointerType==="touch")return;const r=el.getBoundingClientRect(),x=(e.clientX-r.left)/r.width-.5,y=(e.clientY-r.top)/r.height-.5;el.style.setProperty("--view-y",(x*15-3)+"deg");el.style.setProperty("--view-x",(-y*13+2)+"deg");el.style.setProperty("--view-z",(x*4)+"deg")},{passive:true});
 el.addEventListener("pointerleave",()=>["--view-x","--view-y","--view-z"].forEach(k=>el.style.removeProperty(k)));
}
})();