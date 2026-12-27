using Microsoft.AspNetCore.Html;
using Microsoft.AspNetCore.Http;

class Page {
    HttpRequest Request;
    string Render() => Request.Query["body"].ToString();
}
