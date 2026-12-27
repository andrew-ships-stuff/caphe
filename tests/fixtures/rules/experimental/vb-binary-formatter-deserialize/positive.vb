Imports System.Runtime.Serialization.Formatters.Binary
Function Decode(stream As System.IO.Stream) As Object
    Return (New BinaryFormatter()).Deserialize(stream)
End Function
