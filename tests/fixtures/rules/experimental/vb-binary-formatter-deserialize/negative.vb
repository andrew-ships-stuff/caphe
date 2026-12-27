Imports System.Text.Json
Function Decode(stream As System.IO.Stream) As Object
    Return JsonSerializer.Deserialize(Of Object)(stream)
End Function
