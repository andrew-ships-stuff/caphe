using Microsoft.AspNetCore.Html;
using Microsoft.AspNetCore.Http;

class Page {
    HttpRequest Request;
    HtmlString Render() => new HtmlString(Request.Query["body"].ToString());
}
