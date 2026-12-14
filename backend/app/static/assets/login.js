document.querySelector("#login").addEventListener("submit", async event => {
     event.preventDefault();
     const response = await fetch("/api/v1/auth/login", {
       method:"POST", headers:{"Content-Type":"application/json"},
       body:JSON.stringify({email:email.value,password:password.value})
     });
     if(response.ok) location.href="/";
     else document.querySelector("#error").textContent="Invalid credentials or too many attempts.";
});
